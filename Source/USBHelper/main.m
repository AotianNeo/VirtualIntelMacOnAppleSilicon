// USB-only privileged service. The VM, disks, display and app stay unprivileged.
#import "VIMUSBProtocol.h"
#import "VIMUSBDevicePolicy.h"
#import "VIMUSBTrust.h" // generated from the actual selected signing identity
#import "../compat/VIMHelperXPC.h"
#import <Security/Security.h>
#import <IOKit/IOKitLib.h>
#import <os/log.h>
#include <libusb.h>
#include <usbredirhost.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/proc_info.h>
#include <libproc.h>
#include <bsm/libbsm.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>

static void USBConfigureSocketBuffers(int fd) {
    if(fd<0)return;
    const int target=512*1024;
    int current=0;socklen_t len=sizeof(current);
    if(getsockopt(fd,SOL_SOCKET,SO_SNDBUF,&current,&len)<0||current<target)
        setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&target,sizeof(target));
    current=0;len=sizeof(current);
    if(getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&current,&len)<0||current<target)
        setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&target,sizeof(target));
}

@class VIMUSBWorker;
static NSMutableDictionary<NSNumber *,VIMUSBWorker *> *busyWorkers;
static NSObject *ownershipLock;

static id Property(io_registry_entry_t entry,CFStringRef key) {
    return CFBridgingRelease(IORegistryEntryCreateCFProperty(entry,key,NULL,0));
}
#import "VIMUSBPolicyProbe.h"
static BOOL USBSetNonBlocking(int fd) {
    int flags=fcntl(fd,F_GETFL,0);
    return flags>=0&&fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0;
}

static NSString *USBMountSourceDevicePath(const char *mntfromname) {
    if(!mntfromname)return @"";
    const char *at=strrchr(mntfromname,'@');
    if(at&&strncmp(at+1,"/dev/",5)==0)return @(at+1);
    return @(mntfromname);
}

static NSString *USBChildRequirementForClientRequirement(NSString *clientRequirement) {
    if(![clientRequirement isKindOfClass:NSString.class]||!clientRequirement.length)return nil;
    NSRegularExpression *regex=[NSRegularExpression regularExpressionWithPattern:@"identifier\\s+\"([^\"]+)\"" options:0 error:NULL];
    NSTextCheckingResult *match=[regex firstMatchInString:clientRequirement options:0 range:NSMakeRange(0,clientRequirement.length)];
    if(!match||match.numberOfRanges<2)return clientRequirement;
    NSString *appID=[clientRequirement substringWithRange:[match rangeAtIndex:1]];
    if(!appID.length)return clientRequirement;
    NSString *expanded=[NSString stringWithFormat:@"(identifier \"%@.qemu\" or identifier \"qemu-system-x86_64\" or identifier \"%@\")",appID,appID];
    return [clientRequirement stringByReplacingCharactersInRange:match.range withString:expanded];
}

static BOOL USBVerifyPeerSocket(int fd,uid_t expectedUID,pid_t expectedChildPID,pid_t expectedClientPID,NSString *requirement) {
    if(fd<0||expectedChildPID<=0||expectedClientPID<=0||!requirement.length)return NO;
    audit_token_t peerToken;
    socklen_t peerTokenLen=sizeof(peerToken);
    memset(&peerToken,0,sizeof(peerToken));
    if(getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&peerToken,&peerTokenLen)!=0||peerTokenLen!=sizeof(peerToken))return NO;
    if(audit_token_to_euid(peerToken)!=expectedUID||audit_token_to_pid(peerToken)!=expectedChildPID)return NO;
    uid_t uid=0;gid_t gid=0;
    if(getpeereid(fd,&uid,&gid)!=0||uid!=expectedUID)return NO;
    struct proc_bsdinfo child;
    if(proc_pidinfo(expectedChildPID,PROC_PIDTBSDINFO,0,&child,sizeof(child))!=sizeof(child)||
       child.pbi_uid!=expectedUID||child.pbi_ppid!=(uint32_t)expectedClientPID)return NO;
    SecCodeRef peerCode=NULL;SecRequirementRef policy=NULL;
    NSData *tokenData=[NSData dataWithBytes:&peerToken length:sizeof(peerToken)];
    NSDictionary *attributes=@{(__bridge NSString *)kSecGuestAttributeAudit:tokenData};
    OSStatus status=SecCodeCopyGuestWithAttributes(NULL,(__bridge CFDictionaryRef)attributes,kSecCSDefaultFlags,&peerCode);
    if(!status)status=SecRequirementCreateWithString((__bridge CFStringRef)requirement,kSecCSDefaultFlags,&policy);
    if(!status)status=SecCodeCheckValidity(peerCode,kSecCSDefaultFlags,policy);
    if(peerCode)CFRelease(peerCode);
    if(policy)CFRelease(policy);
    return status==errSecSuccess;
}

static BOOL NumberInRange(id value,uint64_t maximum) {
    if(![value isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID())return NO;
    NSNumber *number=(NSNumber *)value;
    if(CFGetTypeID((__bridge CFTypeRef)number)!=CFNumberGetTypeID()||CFNumberIsFloatType((__bridge CFNumberRef)number))return NO;
    if([number compare:@0]!=NSOrderedDescending)return NO;
    uint64_t raw=number.unsignedLongLongValue;
    return raw>0&&raw<=maximum&&[number isEqual:@(raw)];
}
static NSString *TrimmedString(id value) {
    if(![value isKindOfClass:NSString.class])return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}
static NSDictionary *ResolveDevice(NSDictionary *identity,NSError **error) {
    if(!NumberInRange(identity[@"LocationID"],UINT32_MAX)||!NumberInRange(identity[@"VendorID"],UINT16_MAX)||!NumberInRange(identity[@"ProductID"],UINT16_MAX)) {
        *error=VIMUSBError(@"The USB device identity is invalid.");return nil;
    }
    NSString *expectedSerial=TrimmedString(identity[@"SerialNumber"]);
    NSNumber *expectedEntry=[identity[@"RegistryEntryID"] isKindOfClass:NSNumber.class]?identity[@"RegistryEntryID"]:nil;
    io_iterator_t iterator=0;NSDictionary *resolved=nil;
    if(IOServiceGetMatchingServices(MACH_PORT_NULL,IOServiceMatching("IOUSBHostDevice"),&iterator)!=KERN_SUCCESS) {
        *error=VIMUSBError(@"USB devices are unavailable.");return nil;
    }
    for(io_service_t device;(device=IOIteratorNext(iterator));IOObjectRelease(device)) {
        if([Property(device,CFSTR("locationID")) unsignedIntValue]!=[identity[@"LocationID"] unsignedIntValue]||
           ![Property(device,CFSTR("idVendor")) isEqual:identity[@"VendorID"]]||
           ![Property(device,CFSTR("idProduct")) isEqual:identity[@"ProductID"]])continue;
        if(expectedSerial.length) {
            NSString *actualSerial=TrimmedString(Property(device,CFSTR("USB Serial Number"))?:Property(device,CFSTR("kUSBSerialNumberString")));
            if(![actualSerial isEqual:expectedSerial])continue;
        } else if(expectedEntry&&expectedEntry.unsignedLongLongValue>0) {
            uint64_t entryID=0;
            if(IORegistryEntryGetRegistryEntryID(device,&entryID)!=KERN_SUCCESS||
               entryID!=expectedEntry.unsignedLongLongValue)continue;
        }
        if(VIMUSBIsInternal(device)||[Property(device,CFSTR("bDeviceClass")) integerValue]==9) {
            *error=VIMUSBError(@"Built-in USB devices and hubs cannot be assigned to a virtual machine.");continue;
        }
        NSMutableSet *disks=[NSMutableSet new];io_iterator_t descendants=0;
        if(IORegistryEntryCreateIterator(device,kIOServicePlane,kIORegistryIterateRecursively,&descendants)!=KERN_SUCCESS) {
            *error=VIMUSBError(@"The USB device’s storage could not be checked.");continue;
        }
        for(io_registry_entry_t child;(child=IOIteratorNext(descendants));IOObjectRelease(child)) {
            if(IOObjectConformsTo(child,"IOMedia")) {
                id name=Property(child,CFSTR("BSD Name"));
                if([name isKindOfClass:NSString.class])[disks addObject:[@"/dev/" stringByAppendingString:name]];
            }
        }
        IOObjectRelease(descendants);
        // Independently refuse all mounted storage. The unprivileged app may
        // normally eject a selected disk, but root never unmounts or opens one.
        struct statfs *mounts=NULL;int count=getmntinfo_r_np(&mounts,MNT_NOWAIT);BOOL mounted=count<=0;
        for(int i=0;i<count;i++)if([disks containsObject:USBMountSourceDevicePath(mounts[i].f_mntfromname)])mounted=YES;
        free(mounts);
        if(mounted){*error=VIMUSBErrorWithCode(VIMUSBErrorCodeMountedStorage,@"Eject this device’s disks on this Mac before connecting it to the virtual machine.");continue;}
        NSNumber *address=Property(device,CFSTR("USB Address"));
        if(!NumberInRange(address,127)){*error=VIMUSBError(@"The USB device was disconnected.");continue;}
        NSNumber *sessionID=Property(device,CFSTR("sessionID"));
        if(!NumberInRange(sessionID,UINT64_MAX)||sessionID.unsignedLongLongValue==0) {
            *error=VIMUSBError(@"The USB device identity could not be verified. Reconnect it and try again.");continue;
        }
        NSMutableDictionary *matched=[@{
            @"LocationID":identity[@"LocationID"],
            @"VendorID":identity[@"VendorID"],
            @"ProductID":identity[@"ProductID"],
            @"Bus":@([identity[@"LocationID"] unsignedIntValue]>>24),
            @"Address":address,
            @"SessionID":sessionID,
        } mutableCopy];
        if(expectedSerial.length) {
            matched[@"SerialNumber"]=expectedSerial;
        } else {
            uint64_t matchedEntryID=0;
            if(expectedEntry&&expectedEntry.unsignedLongLongValue>0)matched[@"RegistryEntryID"]=expectedEntry;
            else if(IORegistryEntryGetRegistryEntryID(device,&matchedEntryID)==KERN_SUCCESS&&matchedEntryID>0)matched[@"RegistryEntryID"]=@(matchedEntryID);
        }
        resolved=matched;
        IOObjectRelease(device);
        break;
    }
    IOObjectRelease(iterator);
    if(!resolved&&!*error)*error=VIMUSBError(@"The USB device was disconnected or changed. Reconnect it and try again.");
    return resolved;
}

@interface VIMUSBWorker : NSObject {
@public int _socket;
@public int _wakeReadFD;
@public int _wakeWriteFD;
@public pthread_mutex_t _pollLock;
@public struct pollfd *_usbPollFDs;
@public size_t _usbPollCount;
@public size_t _usbPollCapacity;
@public _Atomic BOOL _cancelledFlag;
}
@property NSDictionary *identity;
@property NSFileHandle *listener;
@property pid_t childPID;
@property pid_t clientPID;
@property uid_t clientUID;
@property (readonly,getter=isCancelled) BOOL cancelled;
@property BOOL captured;
@property NSError *failure;
@property NSString *transportFailure;
@property NSString *backendFailure;
@property NSUInteger warningCount;
@property BOOL traceStorageMetadata;
@property dispatch_group_t ready;
@property dispatch_group_t finishedGroup;
@property unsigned backendInfoCount;
- (void)run;
- (void)runEventLoopWithContext:(libusb_context *)usb host:(struct usbredirhost *)host;
- (void)cancel;
- (void)wakeEventLoop;
@end

static _Thread_local void *currentUSBWorker;
static void USBBackendLog(libusb_context *context,enum libusb_log_level level,const char *message) {
    (void)context;
    if(level==LIBUSB_LOG_LEVEL_INFO&&currentUSBWorker) {
        VIMUSBWorker *worker=(__bridge VIMUSBWorker *)currentUSBWorker;
        if(worker.traceStorageMetadata&&worker.backendInfoCount++<32)
            os_log(OS_LOG_DEFAULT,"USB backend ownership: %{public}s",message);
    }
    if(level<=LIBUSB_LOG_LEVEL_WARNING&&currentUSBWorker) {
        VIMUSBWorker *worker=(__bridge VIMUSBWorker *)currentUSBWorker;
        NSString *detail=[@(message) stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(worker.backendFailure.length<2048)worker.backendFailure=worker.backendFailure?[worker.backendFailure stringByAppendingFormat:@"; %@",detail]:detail;
    }
}
static void USBLog(void *context,int level,const char *message) {
    VIMUSBWorker *worker=(__bridge VIMUSBWorker *)context;
    if(worker.traceStorageMetadata&&level==usbredirparser_info&&
       (!strncmp(message,"usbredirhost: UAS ",sizeof("usbredirhost: UAS ")-1)||
        !strncmp(message,"usbredirhost: BOT ",sizeof("usbredirhost: BOT ")-1))) {
        os_log(OS_LOG_DEFAULT,"USB metadata: %{public}s",message);return;
    }
    if(level<=usbredirparser_warning) {
        // Only usbredir's bounded warning/error descriptions, never USB data.
        @synchronized(worker){
            NSString *detail=@(message);
            worker.transportFailure=detail;
            // Exceptional metadata only, bounded per connection, never USB
            // payloads. Retain enough context to diagnose an actual failed
            // guest mount without enabling packet-level tracing.
            if(worker.warningCount++<8)os_log(OS_LOG_DEFAULT,"USB transport: %{public}@",[detail substringToIndex:MIN(detail.length,1024)]);
        }
    }
}
static int USBRead(void *context,uint8_t *bytes,int count) {
    VIMUSBWorker *worker=(__bridge VIMUSBWorker *)context;
    if(atomic_load_explicit(&worker->_cancelledFlag,memory_order_relaxed))return -1;
    ssize_t result=recv(worker->_socket,bytes,count,0);
    if(result<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))return 0;
    return result>0?(int)result:-1;
}
static int USBWrite(void *context,uint8_t *bytes,int count) {
    VIMUSBWorker *worker=(__bridge VIMUSBWorker *)context;
    if(atomic_load_explicit(&worker->_cancelledFlag,memory_order_relaxed))return -1;
    ssize_t result=send(worker->_socket,bytes,count,0);
    if(result<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))return 0;
    return result>0?(int)result:-1;
}
static void USBPollFDAdded(int fd,short events,void *userData) {
    VIMUSBWorker *worker=(__bridge VIMUSBWorker *)userData;
    if(!worker||fd<0)return;
    pthread_mutex_lock(&worker->_pollLock);
    BOOL updated=NO;
    for(size_t i=0;i<worker->_usbPollCount;i++) {
        if(worker->_usbPollFDs[i].fd==fd) {
            worker->_usbPollFDs[i].events=events;
            updated=YES;
            break;
        }
    }
    if(!updated) {
        if(worker->_usbPollCount==worker->_usbPollCapacity) {
            size_t nextCap=worker->_usbPollCapacity?worker->_usbPollCapacity*2:8;
            struct pollfd *grown=realloc(worker->_usbPollFDs,nextCap*sizeof(*grown));
            if(grown){worker->_usbPollFDs=grown;worker->_usbPollCapacity=nextCap;}
        }
        if(worker->_usbPollCount<worker->_usbPollCapacity) {
            worker->_usbPollFDs[worker->_usbPollCount++]=(struct pollfd){fd,events,0};
        }
    }
    pthread_mutex_unlock(&worker->_pollLock);
    [worker wakeEventLoop];
}
static void USBPollFDRemoved(int fd,void *userData) {
    VIMUSBWorker *worker=(__bridge VIMUSBWorker *)userData;
    if(!worker||fd<0)return;
    pthread_mutex_lock(&worker->_pollLock);
    for(size_t i=0;i<worker->_usbPollCount;i++) {
        if(worker->_usbPollFDs[i].fd==fd) {
            worker->_usbPollFDs[i]=worker->_usbPollFDs[--worker->_usbPollCount];
            break;
        }
    }
    pthread_mutex_unlock(&worker->_pollLock);
    [worker wakeEventLoop];
}
static int USBAcceptFromListener(VIMUSBWorker *worker,int listener,int (*acceptFn)(int,struct sockaddr *,socklen_t *)) {
    // Bound accept without blocking the service or its invalidation handlers.
    for(int ticks=0;ticks<300&&!atomic_load_explicit(&worker->_cancelledFlag,memory_order_acquire);ticks++) {
        struct pollfd pending[2]={{listener,POLLIN,0},{worker->_wakeReadFD,(short)(worker->_wakeReadFD>=0?POLLIN:0),0}};
        int available=poll(pending,worker->_wakeReadFD>=0?2:1,100);
        if(available<0&&errno==EINTR)continue;
        if(worker->_wakeReadFD>=0&&(pending[1].revents&POLLIN)) {
            uint8_t drain[32];while(read(worker->_wakeReadFD,drain,sizeof(drain))>0){}
            if(atomic_load_explicit(&worker->_cancelledFlag,memory_order_acquire))break;
        }
        if(available>0&&(pending[0].revents&POLLIN)) {
            int accepted=acceptFn(listener,NULL,NULL);
            if(accepted>=0)return accepted;
            if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK||errno==ECONNABORTED)continue;
            break;
        }
        if(available<0||pending[0].revents&(POLLHUP|POLLERR|POLLNVAL))break;
    }
    return -1;
}
@implementation VIMUSBWorker
- (instancetype)init {
    if((self=[super init])) {
        _socket=-1;_wakeReadFD=-1;_wakeWriteFD=-1;
        atomic_init(&_cancelledFlag,NO);
        pthread_mutex_init(&_pollLock,NULL);
        int wake[2]={-1,-1};
        if(pipe(wake)==0) {
            int rFlags=fcntl(wake[0],F_GETFL,0),wFlags=fcntl(wake[1],F_GETFL,0);
            if(rFlags>=0&&wFlags>=0&&
               fcntl(wake[0],F_SETFL,rFlags|O_NONBLOCK)==0&&
               fcntl(wake[1],F_SETFL,wFlags|O_NONBLOCK)==0) {
                fcntl(wake[0],F_SETFD,FD_CLOEXEC);
                fcntl(wake[1],F_SETFD,FD_CLOEXEC);
                _wakeReadFD=wake[0];_wakeWriteFD=wake[1];
            } else {
                close(wake[0]);close(wake[1]);
            }
        }
        _ready=dispatch_group_create();
        _finishedGroup=dispatch_group_create();
    }
    return self;
}
- (void)dealloc {
    if(_wakeReadFD>=0){close(_wakeReadFD);_wakeReadFD=-1;}
    if(_wakeWriteFD>=0){close(_wakeWriteFD);_wakeWriteFD=-1;}
    free(_usbPollFDs);_usbPollFDs=NULL;
    pthread_mutex_destroy(&_pollLock);
}
- (void)wakeEventLoop {
    @synchronized(self) {
        if(_wakeWriteFD>=0) {
            uint8_t signalByte=1;
            ssize_t ignored=write(_wakeWriteFD,&signalByte,1);
            (void)ignored;
        }
    }
}
- (void)cancel {
    atomic_store_explicit(&_cancelledFlag,YES,memory_order_release);
    [self wakeEventLoop];
}
- (BOOL)isCancelled {return atomic_load_explicit(&_cancelledFlag,memory_order_acquire);}
- (void)runEventLoopWithContext:(libusb_context *)usb host:(struct usbredirhost *)host {
    struct pollfd stackFDs[16];
    struct pollfd *pollFDs=stackFDs;
    size_t pollCapacity=sizeof(stackFDs)/sizeof(stackFDs[0]);
    while(!self.isCancelled) {
        if(usbredirhost_has_data_to_write(host)&&usbredirhost_write_guest_data(host)<0)break;
        size_t usbCount=0;
        pthread_mutex_lock(&_pollLock);
        size_t needed=2+_usbPollCount;
        if(needed>pollCapacity) {
            struct pollfd *grown=realloc(pollFDs==stackFDs?NULL:pollFDs,needed*sizeof(*pollFDs));
            if(!grown){pthread_mutex_unlock(&_pollLock);break;}
            pollFDs=grown;pollCapacity=needed;
        }
        pollFDs[0]=(struct pollfd){_socket,(short)(POLLIN|(usbredirhost_has_data_to_write(host)?POLLOUT:0)),0};
        pollFDs[1]=(struct pollfd){_wakeReadFD,(short)(_wakeReadFD>=0?POLLIN:0),0};
        usbCount=_usbPollCount;
        if(usbCount>0)memcpy(pollFDs+2,_usbPollFDs,usbCount*sizeof(*pollFDs));
        pthread_mutex_unlock(&_pollLock);

        int timeoutMs=(usbCount>0&&_wakeReadFD>=0)?250:(usbCount>0?10:1);
        BOOL libusbTimeoutExpired=NO;
        struct timeval nextTimeout={0,0};
        if(libusb_get_next_timeout(usb,&nextTimeout)>0) {
            if(nextTimeout.tv_sec<0||(nextTimeout.tv_sec==0&&nextTimeout.tv_usec<=0)) {
                libusbTimeoutExpired=YES;
                timeoutMs=0;
            } else {
                int64_t ms=(int64_t)nextTimeout.tv_sec*1000+(nextTimeout.tv_usec+999)/1000;
                if(ms<0)ms=0;
                if(ms<timeoutMs)timeoutMs=(int)ms;
            }
        }
        int available=poll(pollFDs,(nfds_t)(2+usbCount),timeoutMs);
        if(available<0) {
            if(errno==EINTR)continue;
            break;
        }
        if(_wakeReadFD>=0&&(pollFDs[1].revents&POLLIN)) {
            uint8_t drain[64];
            while(read(_wakeReadFD,drain,sizeof(drain))>0){}
            if(self.isCancelled)break;
        }
        if(pollFDs[0].revents&(POLLERR|POLLNVAL))break;
        if(pollFDs[0].revents&POLLIN) {
            if(usbredirhost_read_guest_data(host)<0)break;
        } else if(pollFDs[0].revents&POLLHUP) {
            break;
        }
        BOOL usbReady=(available==0||usbCount==0||libusbTimeoutExpired);
        if(!usbReady) {
            for(size_t i=0;i<usbCount;i++) {
                if(pollFDs[2+i].revents){usbReady=YES;break;}
            }
        }
        if(usbReady) {
            struct timeval zero={0,0};
            int result=libusb_handle_events_timeout_completed(usb,&zero,NULL);
            if(result<0&&result!=LIBUSB_ERROR_INTERRUPTED)break;
        }
        if(usbredirhost_has_data_to_write(host)&&usbredirhost_write_guest_data(host)<0)break;
        if(pollFDs[0].revents&POLLHUP)break;
    }
    if(pollFDs!=stackFDs)free(pollFDs);
}
- (void)run {
    @autoreleasepool {
    libusb_context *usb=NULL;libusb_device_handle *handle=NULL;struct usbredirhost *host=NULL;NSError *failure=nil;NSDictionary *device=nil;NSNumber *expectedSession=nil;
    BOOL pollNotifiersInstalled=NO;
    int listener=self.listener.fileDescriptor;
    struct sockaddr_un local;socklen_t length=sizeof(local);int type=0;socklen_t optionLength=sizeof(type);
    if(getsockname(listener,(struct sockaddr *)&local,&length)||local.sun_family!=AF_UNIX||
       getsockopt(listener,SOL_SOCKET,SO_TYPE,&type,&optionLength)||type!=SOCK_STREAM) {
        failure=VIMUSBError(@"USB requires a local stream socket.");goto finished;
    }
    // Darwin Unix sockets reject SO_ACCEPTCONN with ENOPROTOOPT, including on
    // a valid listener. A successful accept below proves passive/listening state
    // before any device capture. Keep it nonblocking even if the peer vanishes.
    if(!USBSetNonBlocking(listener)) {
        failure=VIMUSBError(@"Could not configure the USB listener.");goto finished;
    }
    _socket=USBAcceptFromListener(self,listener,accept);
    if(_socket<0){failure=VIMUSBError(@"The virtual machine did not connect to its USB service. Try connecting the device again.");goto finished;}
    if(!USBVerifyPeerSocket(_socket,self.clientUID,self.childPID,self.clientPID,USBChildRequirementForClientRequirement(VIM_USB_CLIENT_REQUIREMENT))) {
        failure=VIMUSBError(@"The USB connection does not belong to this app’s virtual machine.");goto finished;
    }
    int noSignal=1;
    setsockopt(_socket,SOL_SOCKET,SO_NOSIGPIPE,&noSignal,sizeof(noSignal));
    if(!USBSetNonBlocking(_socket)||fcntl(_socket,F_SETFD,FD_CLOEXEC)<0) {
        failure=VIMUSBError(@"Could not configure the USB connection.");goto finished;
    }
    USBConfigureSocketBuffers(_socket);
    device=ResolveDevice(self.identity,&failure);
    if(!device||self.isCancelled)goto finished;
    if(libusb_init(&usb)){failure=VIMUSBError(@"The USB capture service could not start.");goto finished;}
    currentUSBWorker=(__bridge void *)self;
    libusb_set_log_cb(usb,USBBackendLog,LIBUSB_LOG_CB_CONTEXT);
    libusb_set_option(usb,LIBUSB_OPTION_LOG_LEVEL,LIBUSB_LOG_LEVEL_WARNING);
    expectedSession=[device[@"SessionID"] isKindOfClass:NSNumber.class]?device[@"SessionID"]:nil;
    if(!expectedSession||expectedSession.unsignedLongLongValue==0){failure=VIMUSBError(@"The USB device identity could not be verified.");goto finished;}
    libusb_device **list=NULL;ssize_t count=libusb_get_device_list(usb,&list);
    if(count>=0) {
        for(ssize_t index=0;index<count;index++) {
            struct libusb_device_descriptor desc;
            if(libusb_get_bus_number(list[index])==[device[@"Bus"] intValue]&&libusb_get_device_address(list[index])==[device[@"Address"] intValue]&&
               libusb_get_session_data(list[index])==(unsigned long)expectedSession.unsignedLongLongValue&&
               !libusb_get_device_descriptor(list[index],&desc)&&desc.idVendor==[device[@"VendorID"] intValue]&&desc.idProduct==[device[@"ProductID"] intValue]) {
                int result=libusb_open(list[index],&handle);
                if(result)failure=VIMUSBError([NSString stringWithFormat:@"The USB device could not be opened (%s).",libusb_error_name(result)]);
                break;
            }
        }
        libusb_free_device_list(list,1);
    }
    if(!handle){if(!failure)failure=VIMUSBError(@"The USB device disappeared before it could be connected.");goto finished;}
    // usbredirhost takes ownership, including on failure. Its normal Darwin
    // libusb capture path runs here as root, never inside the emulator.
    host=usbredirhost_open(usb,handle,USBLog,USBRead,USBWrite,(__bridge void *)self,"ChimeraVM USB",
        self.traceStorageMetadata?usbredirparser_info:usbredirparser_warning,
        self.traceStorageMetadata?usbredirhost_fl_scsi_metadata:0);handle=NULL;
    if(!host){failure=VIMUSBError([NSString stringWithFormat:@"This Mac could not release the USB device. %@%@",self.transportFailure?:@"",self.backendFailure?[@" " stringByAppendingString:self.backendFailure]:@""]);goto finished;}
    if(self.isCancelled)goto finished;
    // Subscribe to libusb's event file descriptors (Darwin's internal event
    // pipe) so completed async USB transfers wake poll() immediately rather
    // than stalling on a 1 ms polling interval for every CBW/DATA/CSW phase.
    libusb_set_pollfd_notifiers(usb,USBPollFDAdded,USBPollFDRemoved,(__bridge void *)self);
    pollNotifiersInstalled=YES;
    const struct libusb_pollfd **initialPollFDs=libusb_get_pollfds(usb);
    if(initialPollFDs) {
        for(size_t i=0;initialPollFDs[i];i++)
            USBPollFDAdded(initialPollFDs[i]->fd,initialPollFDs[i]->events,(__bridge void *)self);
        libusb_free_pollfds(initialPollFDs);
    }
    // Flush initial hello / device_connect packets immediately before sleeping.
    if(usbredirhost_has_data_to_write(host)&&usbredirhost_write_guest_data(host)<0) {
        failure=VIMUSBError(@"The virtual machine closed its USB connection during capture.");goto finished;
    }
    // Publish a single result to every waiter, including repeated requests.
    @synchronized(self){self.captured=YES;}
    dispatch_group_leave(self.ready);
    [self runEventLoopWithContext:usb host:host];
finished:
    [self cancel];
    if(pollNotifiersInstalled&&usb)libusb_set_pollfd_notifiers(usb,NULL,NULL,NULL);
    if(failure)NSLog(@"USB connection ended before capture: %@",failure.localizedDescription);
    if(!self.captured) {
        @synchronized(self){self.failure=failure?:VIMUSBError(@"The USB connection was cancelled.");}
        dispatch_group_leave(self.ready);
    }
    if(host)usbredirhost_close(host);else if(handle)libusb_close(handle);
    if(usb)libusb_exit(usb);
    currentUSBWorker=NULL;
    if(_socket>=0){close(_socket);_socket=-1;}
    @synchronized(self) {
        if(_wakeWriteFD>=0){close(_wakeWriteFD);_wakeWriteFD=-1;}
        if(_wakeReadFD>=0){close(_wakeReadFD);_wakeReadFD=-1;}
    }
    pthread_mutex_lock(&_pollLock);
    free(_usbPollFDs);_usbPollFDs=NULL;_usbPollCount=0;_usbPollCapacity=0;
    pthread_mutex_unlock(&_pollLock);
    [self.listener closeFile];self.listener=nil;
    @synchronized(ownershipLock){
        NSNumber *locationID=self.identity[@"LocationID"];
        if(locationID&&busyWorkers[locationID]==self){
            [busyWorkers removeObjectForKey:locationID];
        }
    }
    dispatch_group_leave(self.finishedGroup);
    }
}
@end

@interface VIMUSBService : NSObject <VIMHelperService,VIMUSBHelperProtocol>
@property pid_t clientPID;
@property uid_t clientUID;
@property BOOL invalidated;
@property NSMutableDictionary<NSString *,VIMUSBWorker *> *workers;
@end
@implementation VIMUSBService
- (instancetype)init {if((self=[super init]))_workers=[NSMutableDictionary new];return self;}
- (void)connectionInvalidated {
    @synchronized(self){self.invalidated=YES;for(VIMUSBWorker *worker in self.workers.allValues)[worker cancel];[self.workers removeAllObjects];}
}
- (void)handleMessage:(xpc_object_t)message {
    xpc_connection_t peer=xpc_dictionary_get_remote_connection(message);
    pid_t sender=xpc_connection_get_pid(peer);uid_t uid=xpc_connection_get_euid(peer);
    if(!self.clientPID){self.clientPID=sender;self.clientUID=uid;}
    if(self.clientPID!=sender||self.clientUID!=uid){xpc_connection_cancel(peer);return;}
    const char *operation=xpc_dictionary_get_string(message,"operation");NSDictionary *payload=VIMHelperPayload(message);
    if(!operation||!payload){VIMHelperReply(message,nil,nil,VIMUSBError(@"The USB request is invalid."));return;}
    if(!strcmp(operation,"status"))[self statusWithReply:^(NSDictionary *result){VIMHelperReply(message,result,nil,nil);}];
    else if(!strcmp(operation,"check-storage")&&[payload[@"UserSession"] isKindOfClass:NSNumber.class])
        [self checkStorageInterface:payload[@"Identity"] inUserSession:[payload[@"UserSession"] boolValue]
            reply:^(NSDictionary *result,NSError *error){VIMHelperReply(message,result,nil,error);}];
    else if(!strcmp(operation,"begin-device"))
        [self beginDevice:payload[@"Identity"] listener:VIMHelperCopyHandle(message,"listener") processID:payload[@"ProcessID"]
            reply:^(NSString *session,NSError *error){VIMHelperReply(message,session?@{@"Session":session}:nil,nil,error);}];
    else if(!strcmp(operation,"wait-capture")&&[payload[@"Session"] isKindOfClass:NSString.class])
        [self waitForCapture:payload[@"Session"] reply:^(NSError *error){VIMHelperReply(message,nil,nil,error);}];
    else if(!strcmp(operation,"end-session")&&[payload[@"Session"] isKindOfClass:NSString.class])
        [self endSession:payload[@"Session"] reply:^{VIMHelperReply(message,nil,nil,nil);}];
    else VIMHelperReply(message,nil,nil,VIMUSBError(@"The USB request is invalid."));
}
- (void)statusWithReply:(void (^)(NSDictionary *))reply {
    NSMutableDictionary *status=[@{@"Protocol":@(VIM_USB_PROTOCOL),@"SourceHash":VIM_USB_SOURCE_HASH} mutableCopy];
    @synchronized(self){for(VIMUSBWorker *worker in self.workers.allValues)@synchronized(worker){if(worker.failure)status[@"LastConnectionError"]=worker.failure.localizedDescription;}}
    reply(status);
}
- (NSError *)consoleUserError {
    struct stat console;
    if(stat("/dev/console",&console)||console.st_uid!=self.clientUID)
        return VIMUSBError(@"Sign in to this Mac before connecting USB devices.");
    return nil;
}
- (void)checkStorageInterface:(NSDictionary *)identity inUserSession:(BOOL)userSession reply:(void (^)(NSDictionary *,NSError *))reply {
    if(![identity isKindOfClass:NSDictionary.class]||!NumberInRange(identity[@"LocationID"],UINT32_MAX)||
       !NumberInRange(identity[@"VendorID"],UINT16_MAX)||!NumberInRange(identity[@"ProductID"],UINT16_MAX)) {
        reply(nil,VIMUSBError(@"The USB device identity is invalid."));return;
    }
    NSError *accessError=[self consoleUserError];
    if(accessError){reply(nil,accessError);return;}
    // Only our root-owned installed executable and numerical device identity.
    // No client-supplied paths, commands, environment or output files.
    NSString *program=[@"/Library/PrivilegedHelperTools/" stringByAppendingString:VIM_USB_SERVICE];
    NSArray *arguments=@[@"--interface-policy-probe",[identity[@"LocationID"] stringValue],
        [identity[@"VendorID"] stringValue],[identity[@"ProductID"] stringValue]];
    uid_t user=self.clientUID;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool {
        NSTask *task=[NSTask new];
        task.environment=@{@"PATH":@"/usr/bin:/bin:/usr/sbin:/sbin"};
        task.executableURL=[NSURL fileURLWithPath:userSession?@"/bin/launchctl":program];
        task.arguments=userSession?[@[@"asuser",[@(user) stringValue],program] arrayByAddingObjectsFromArray:arguments]:arguments;
        NSPipe *output=[NSPipe pipe];task.standardOutput=output;
        task.standardInput=NSFileHandle.fileHandleWithNullDevice;task.standardError=NSFileHandle.fileHandleWithNullDevice;
        NSError *failure=nil;
        if(![task launchAndReturnError:&failure]){reply(nil,failure);return;}
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,125*NSEC_PER_SEC),dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{if(task.running)[task terminate];});
        NSData *data=[output.fileHandleForReading readDataToEndOfFile];[task waitUntilExit];
        id decoded=data.length<=65536?[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]:nil;
        if(![decoded isKindOfClass:NSDictionary.class]) {
            reply(nil,VIMUSBError(@"The bounded USB access check did not return a result."));return;
        }
        NSMutableDictionary *result=[decoded mutableCopy];result[@"WorkerExitStatus"]=@(task.terminationStatus);
        result[@"UserSessionRequested"]=@(userSession);reply(result,nil);
    }});
}
- (void)beginDevice:(NSDictionary *)identity listener:(NSFileHandle *)listener processID:(NSNumber *)processID reply:(void (^)(NSString *,NSError *))reply {
    if(![identity isKindOfClass:NSDictionary.class]||![listener isKindOfClass:NSFileHandle.class]||!NumberInRange(processID,INT_MAX)||
       !NumberInRange(identity[@"LocationID"],UINT32_MAX)||!NumberInRange(identity[@"VendorID"],UINT16_MAX)||!NumberInRange(identity[@"ProductID"],UINT16_MAX)) {
        reply(nil,VIMUSBError(@"The USB request is invalid."));return;
    }
    NSError *accessError=[self consoleUserError];
    if(accessError){reply(nil,accessError);return;}
    // NSXPC owns the received message's descriptor lifetime. Pin a distinct
    // descriptor before returning the reply and handing work to another queue.
    int listenerFD=fcntl(listener.fileDescriptor,F_DUPFD_CLOEXEC,0);
    if(listenerFD<0){reply(nil,VIMUSBError(@"The USB socket could not be retained."));return;}
    NSFileHandle *ownedListener=[[NSFileHandle alloc] initWithFileDescriptor:listenerFD closeOnDealloc:YES];
    NSNumber *locationID=identity[@"LocationID"];
    BOOL traceStorage=[identity[@"TraceStorageMetadata"] isEqual:@YES];
    pid_t childPID=processID.intValue;
    NSString *(^claimAndStart)(NSDictionary *,VIMUSBWorker **)=^NSString *(NSDictionary *resolved,VIMUSBWorker **retiringWorker){
        if(retiringWorker)*retiringWorker=nil;
        VIMUSBWorker *worker=nil;
        NSString *identifier=nil;
        @synchronized(ownershipLock){
            VIMUSBWorker *existing=busyWorkers[locationID];
            if(existing){
                if(existing.isCancelled&&retiringWorker)*retiringWorker=existing;
                return nil;
            }
            if(busyWorkers.count>=8)return nil;
            worker=[VIMUSBWorker new];worker.identity=resolved;worker.listener=ownedListener;
            worker.traceStorageMetadata=traceStorage;
            worker.clientPID=self.clientPID;worker.clientUID=self.clientUID;worker.childPID=childPID;
            @synchronized(self){
                if(self.invalidated)return nil;
                identifier=NSUUID.UUID.UUIDString;
                dispatch_group_enter(worker.ready);
                self.workers[identifier]=worker;
            }
            busyWorkers[locationID]=worker;
            dispatch_group_enter(worker.finishedGroup);
        }
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{[worker run];});
        return identifier;
    };
    VIMUSBWorker *retiring=nil;
    @synchronized(ownershipLock){
        VIMUSBWorker *existing=busyWorkers[locationID];
        if(existing){
            if(existing.isCancelled)retiring=existing;
            else {
                [ownedListener closeFile];
                reply(nil,VIMUSBError(@"This device is already connected to a virtual machine, or all USB connections are in use."));
                return;
            }
        }
    }
    if(!retiring){
        NSError *failure=nil;NSDictionary *current=ResolveDevice(identity,&failure);
        if(!current){[ownedListener closeFile];reply(nil,failure);return;}
        NSString *identifier=claimAndStart(current,&retiring);
        if(identifier){reply(identifier,nil);return;}
        if(!retiring){
            [ownedListener closeFile];
            reply(nil,VIMUSBError(@"This device is already connected to a virtual machine, or all USB connections are in use."));
            return;
        }
    }
    // During VM reboot or rapid reconnect, wait for the previous session's
    // cancelled worker to finish unwinding usbredirhost_close()/libusb_exit()
    // before resolving storage state and claiming the device. That ensures any
    // host driver reattachment/remount is reported cleanly before accept().
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool {
        BOOL exited=dispatch_group_wait(retiring.finishedGroup,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC))==0;
        if(!exited){
            [ownedListener closeFile];
            reply(nil,VIMUSBError(@"This device is already connected to a virtual machine, or all USB connections are in use."));
            return;
        }
        BOOL clientGone=NO;@synchronized(self){clientGone=self.invalidated;}
        if(clientGone){[ownedListener closeFile];reply(nil,VIMUSBError(@"The USB connection was cancelled."));return;}
        NSError *recheckAccess=[self consoleUserError];
        if(recheckAccess){[ownedListener closeFile];reply(nil,recheckAccess);return;}
        NSError *recheckError=nil;NSDictionary *fresh=ResolveDevice(identity,&recheckError);
        if(!fresh){[ownedListener closeFile];reply(nil,recheckError);return;}
        NSString *claimed=claimAndStart(fresh,NULL);
        if(!claimed){
            [ownedListener closeFile];
            reply(nil,VIMUSBError(@"This device is already connected to a virtual machine, or all USB connections are in use."));
            return;
        }
        reply(claimed,nil);
    }});
}
- (void)waitForCapture:(NSString *)sessionID reply:(void (^)(NSError *))reply {
    VIMUSBWorker *worker;@synchronized(self){worker=self.workers[sessionID];}
    if(!worker){reply(VIMUSBError(@"The USB connection has ended."));return;}
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        BOOL timedOut=dispatch_group_wait(worker.ready,dispatch_time(DISPATCH_TIME_NOW,32*NSEC_PER_SEC))!=0;
        NSError *failure=timedOut?VIMUSBError(@"USB capture did not finish. Reconnect the device and try again."):worker.failure;
        if(!failure&&worker.isCancelled)failure=VIMUSBError(@"The USB connection has ended.");
        if(timedOut)[worker cancel];reply(failure);
    });
}
- (void)endSession:(NSString *)sessionID reply:(void (^)(void))reply {
    @synchronized(self){[self.workers[sessionID] cancel];[self.workers removeObjectForKey:sessionID];}reply();
}
@end
int main(int argc,const char *argv[]) {@autoreleasepool {
    if(geteuid()!=0)return 77;
    if(argc>1) {
        if(!strcmp(argv[1],"--interface-policy-probe"))return VIMUSBRunPolicyProbe(argc,argv);
        return 64;
    }
    signal(SIGPIPE,SIG_IGN);ownershipLock=[NSObject new];busyWorkers=[NSMutableDictionary new];
    __attribute__((objc_precise_lifetime)) xpc_connection_t listener=VIMHelperCreateListener(VIM_USB_SERVICE,VIM_USB_CLIENT_REQUIREMENT,^{return [VIMUSBService new];});
    [[NSRunLoop currentRunLoop] run];(void)listener;
}return 0;}
