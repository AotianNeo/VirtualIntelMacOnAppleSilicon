#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/// Generates a minimal, fully interactive Windows 11 Autounattend.xml that:
/// 1. Bypasses TPM 2.0, Secure Boot, RAM, CPU, and Storage checks in WinPE.
/// 2. Preserves interactive language, edition, product key, and disk partition UI.
/// 3. Sets BypassNRO and AllowUpgradesWithUnsupportedTPMOrCPU in specialize.
/// 4. Hides forced Microsoft online account screens in OOBE (21H2–25H2) so users
///    can create a local ("offline") account interactively without pre-creating one.
NS_INLINE NSString *VIMWin11AutounattendXMLString(void) {
    return
        @"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
         "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\r\n"
         "  <settings pass=\"windowsPE\">\r\n"
         "    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <RunSynchronous>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>1</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\LabConfig\" /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>2</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\LabConfig\" /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>3</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\LabConfig\" /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>4</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\LabConfig\" /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>5</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\LabConfig\" /v BypassStorageCheck /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "      </RunSynchronous>\r\n"
         "    </component>\r\n"
         "  </settings>\r\n"
         "  <settings pass=\"specialize\">\r\n"
         "    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <RunSynchronous>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>1</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE\" /v BypassNRO /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "        <RunSynchronousCommand wcm:action=\"add\">\r\n"
         "          <Order>2</Order>\r\n"
         "          <Path>reg.exe add \"HKLM\\SYSTEM\\Setup\\MoSetup\" /v AllowUpgradesWithUnsupportedTPMOrCPU /t REG_DWORD /d 1 /f</Path>\r\n"
         "        </RunSynchronousCommand>\r\n"
         "      </RunSynchronous>\r\n"
         "    </component>\r\n"
         "  </settings>\r\n"
         "  <settings pass=\"oobeSystem\">\r\n"
         "    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n"
         "      <OOBE>\r\n"
         "        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\r\n"
         "        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\r\n"
         "        <ProtectYourPC>3</ProtectYourPC>\r\n"
         "      </OOBE>\r\n"
         "    </component>\r\n"
         "  </settings>\r\n"
         "</unattend>\r\n";
}

/// Returns YES if the ISO image at `path` contains an El Torito Boot Record
/// Volume Descriptor (identifying a bootable OS installer ISO rather than a
/// driver/tools/data disc such as VMware Tools or virtio-win).
NS_INLINE BOOL VIMISOContainsElToritoBootRecord(NSString *path) {
    if(!path.length)return NO;
    int fd=open(path.fileSystemRepresentation,O_RDONLY|O_CLOEXEC);
    if(fd<0)return NO;
    struct stat st;
    BOOL found=NO;
    if(fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_size>=18*2048) {
        uint8_t sec[2048];
        for(off_t idx=16;idx<32;idx++) {
            ssize_t n=pread(fd,sec,sizeof(sec),idx*2048);
            if(n!=(ssize_t)sizeof(sec))break;
            if(memcmp(sec+1,"CD001",5)!=0)break;
            if(sec[0]==0x00&&memcmp(sec+7,"EL TORITO SPECIFICATION",23)==0) {
                found=YES;
                break;
            }
            if(sec[0]==0xFF)break;
        }
    }
    close(fd);
    return found;
}

/// Decides whether to automatically stage and attach the helper Win11
/// Autounattend.xml CD-ROM alongside `opticalPath`.
NS_INLINE BOOL VIMShouldAttachWin11UnattendISO(NSString *guest,NSDictionary *config,NSString *opticalPath,NSDictionary<NSString *,NSString *> *environment) {
    if(![guest isEqual:@"win11"])return NO;
    if(!opticalPath.length)return NO;
    if([environment[@"VIM_WIN11_UNATTEND"] isEqual:@"0"])return NO;
    if(config[@"Win11AutoUnattend"]&&![config[@"Win11AutoUnattend"] boolValue])return NO;
    return VIMISOContainsElToritoBootRecord(opticalPath);
}

static inline void VIMISOStoreLE16(uint8_t *p,uint16_t v) {
    p[0]=(uint8_t)(v&0xFFu);
    p[1]=(uint8_t)((v>>8)&0xFFu);
}
static inline void VIMISOStoreBE16(uint8_t *p,uint16_t v) {
    p[0]=(uint8_t)((v>>8)&0xFFu);
    p[1]=(uint8_t)(v&0xFFu);
}
static inline void VIMISOStoreBoth16(uint8_t *p,uint16_t v) {
    VIMISOStoreLE16(p,v);
    VIMISOStoreBE16(p+2,v);
}
static inline void VIMISOStoreLE32(uint8_t *p,uint32_t v) {
    p[0]=(uint8_t)(v&0xFFu);
    p[1]=(uint8_t)((v>>8)&0xFFu);
    p[2]=(uint8_t)((v>>16)&0xFFu);
    p[3]=(uint8_t)((v>>24)&0xFFu);
}
static inline void VIMISOStoreBE32(uint8_t *p,uint32_t v) {
    p[0]=(uint8_t)((v>>24)&0xFFu);
    p[1]=(uint8_t)((v>>16)&0xFFu);
    p[2]=(uint8_t)((v>>8)&0xFFu);
    p[3]=(uint8_t)(v&0xFFu);
}
static inline void VIMISOStoreBoth32(uint8_t *p,uint32_t v) {
    VIMISOStoreLE32(p,v);
    VIMISOStoreBE32(p+4,v);
}
static inline void VIMISOFillASCII(uint8_t *dst,size_t len,const char *src) {
    memset(dst,' ',len);
    size_t n=src?strlen(src):0;
    if(n>len)n=len;
    if(n)memcpy(dst,src,n);
}
static inline void VIMISOFillUCS2BE(uint8_t *dst,size_t byteLen,const char *src) {
    for(size_t i=0;i+1<byteLen;i+=2) {
        dst[i]=0x00;
        dst[i+1]=0x20;
    }
    size_t n=src?strlen(src):0;
    size_t maxChars=byteLen/2;
    if(n>maxChars)n=maxChars;
    for(size_t i=0;i<n;i++) {
        dst[i*2]=0x00;
        dst[i*2+1]=(uint8_t)src[i];
    }
}
static inline size_t VIMISOWriteDirRecord(uint8_t *dst,uint32_t lba,uint32_t dataLen,uint8_t flags,const uint8_t *ident,uint8_t identLen) {
    uint8_t recLen=(uint8_t)(33u+identLen+((identLen&1u)==0u?1u:0u));
    memset(dst,0,recLen);
    dst[0]=recLen;
    dst[1]=0;
    VIMISOStoreBoth32(dst+2,lba);
    VIMISOStoreBoth32(dst+10,dataLen);
    // 2026-01-01 00:00:00 UTC (year since 1900)
    dst[18]=126;dst[19]=1;dst[20]=1;dst[21]=0;dst[22]=0;dst[23]=0;dst[24]=0;
    dst[25]=flags;
    dst[26]=0;
    dst[27]=0;
    VIMISOStoreBoth16(dst+28,1);
    dst[32]=identLen;
    memcpy(dst+33,ident,identLen);
    return recLen;
}
static inline void VIMISOStampVolumeDates(uint8_t *vd) {
    static const char kDate[]="2026010100000000";
    static const char kZero[]="0000000000000000";
    memcpy(vd+813,kDate,16);vd[829]=0;
    memcpy(vd+830,kDate,16);vd[846]=0;
    memcpy(vd+847,kZero,16);vd[863]=0;
    memcpy(vd+864,kDate,16);vd[880]=0;
    vd[881]=1;
}

/// Builds a self-contained, non-bootable ISO 9660 Level 2 + Joliet Level 3
/// image containing `/Autounattend.xml` at root with zero external tool deps.
NS_INLINE NSData *VIMBuildSingleFileUnattendISOData(NSData *xmlData) {
    const uint32_t kSector=2048u;
    const uint32_t kPVD=16u,kSVD=17u,kTerm=18u;
    const uint32_t kIsoRoot=19u,kIsoPathL=20u,kIsoPathM=21u;
    const uint32_t kJolRoot=22u,kJolPathL=23u,kJolPathM=24u;
    const uint32_t kDataLBA=25u;
    const uint32_t dataLen=(uint32_t)xmlData.length;
    const uint32_t dataSectors=(dataLen+kSector-1u)/kSector;
    const uint32_t totalSectors=(kDataLBA+dataSectors<32u)?32u:(kDataLBA+dataSectors);

    NSMutableData *iso=[NSMutableData dataWithLength:(NSUInteger)totalSectors*kSector];
    uint8_t *base=(uint8_t *)iso.mutableBytes;

    // 1. Primary Volume Descriptor (ISO 9660 Level 2)
    uint8_t *pvd=base+kPVD*kSector;
    pvd[0]=0x01;memcpy(pvd+1,"CD001",5);pvd[6]=0x01;
    VIMISOFillASCII(pvd+8,32,"");
    VIMISOFillASCII(pvd+40,32,"WIN11UNATTEND");
    VIMISOStoreBoth32(pvd+80,totalSectors);
    VIMISOStoreBoth16(pvd+120,1);
    VIMISOStoreBoth16(pvd+124,1);
    VIMISOStoreBoth16(pvd+128,kSector);
    VIMISOStoreBoth32(pvd+132,10u);
    VIMISOStoreLE32(pvd+140,kIsoPathL);
    VIMISOStoreBE32(pvd+148,kIsoPathM);
    const uint8_t dot=0x00,dotdot=0x01;
    VIMISOWriteDirRecord(pvd+156,kIsoRoot,kSector,0x02,&dot,1);
    VIMISOFillASCII(pvd+190,128,"");
    VIMISOFillASCII(pvd+318,128,"");
    VIMISOFillASCII(pvd+446,128,"VIRTUAL INTEL MAC");
    VIMISOFillASCII(pvd+574,128,"VIRTUAL INTEL MAC");
    VIMISOFillASCII(pvd+702,37,"");
    VIMISOFillASCII(pvd+739,37,"");
    VIMISOFillASCII(pvd+776,37,"");
    VIMISOStampVolumeDates(pvd);

    // 2. Supplementary Volume Descriptor (Joliet UCS-2 Level 3)
    uint8_t *svd=base+kSVD*kSector;
    svd[0]=0x02;memcpy(svd+1,"CD001",5);svd[6]=0x01;
    VIMISOFillUCS2BE(svd+8,32,"");
    VIMISOFillUCS2BE(svd+40,32,"WIN11UNATTEND");
    VIMISOStoreBoth32(svd+80,totalSectors);
    svd[88]=0x25;svd[89]=0x2F;svd[90]=0x45; // "%/E" = Joliet UCS-2 Level 3
    VIMISOStoreBoth16(svd+120,1);
    VIMISOStoreBoth16(svd+124,1);
    VIMISOStoreBoth16(svd+128,kSector);
    VIMISOStoreBoth32(svd+132,10u);
    VIMISOStoreLE32(svd+140,kJolPathL);
    VIMISOStoreBE32(svd+148,kJolPathM);
    VIMISOWriteDirRecord(svd+156,kJolRoot,kSector,0x02,&dot,1);
    VIMISOFillUCS2BE(svd+190,128,"");
    VIMISOFillUCS2BE(svd+318,128,"");
    VIMISOFillUCS2BE(svd+446,128,"VIRTUAL INTEL MAC");
    VIMISOFillUCS2BE(svd+574,128,"VIRTUAL INTEL MAC");
    VIMISOFillUCS2BE(svd+702,37,"");
    VIMISOFillUCS2BE(svd+739,37,"");
    VIMISOFillUCS2BE(svd+776,37,"");
    VIMISOStampVolumeDates(svd);

    // 3. Volume Descriptor Set Terminator
    uint8_t *term=base+kTerm*kSector;
    term[0]=0xFF;memcpy(term+1,"CD001",5);term[6]=0x01;

    // 4. ISO 9660 Root Directory + Path Tables
    uint8_t *isoRoot=base+kIsoRoot*kSector;
    size_t off=0;
    off+=VIMISOWriteDirRecord(isoRoot+off,kIsoRoot,kSector,0x02,&dot,1);
    off+=VIMISOWriteDirRecord(isoRoot+off,kIsoRoot,kSector,0x02,&dotdot,1);
    static const char kIsoName[]="AUTOUNATTEND.XML;1";
    VIMISOWriteDirRecord(isoRoot+off,kDataLBA,dataLen,0x00,(const uint8_t *)kIsoName,(uint8_t)(sizeof(kIsoName)-1));

    uint8_t *isoPL=base+kIsoPathL*kSector;
    isoPL[0]=1;isoPL[1]=0;VIMISOStoreLE32(isoPL+2,kIsoRoot);VIMISOStoreLE16(isoPL+6,1);isoPL[8]=0;isoPL[9]=0;
    uint8_t *isoPM=base+kIsoPathM*kSector;
    isoPM[0]=1;isoPM[1]=0;VIMISOStoreBE32(isoPM+2,kIsoRoot);VIMISOStoreBE16(isoPM+6,1);isoPM[8]=0;isoPM[9]=0;

    // 5. Joliet Root Directory + Path Tables
    uint8_t *jolRoot=base+kJolRoot*kSector;
    off=0;
    off+=VIMISOWriteDirRecord(jolRoot+off,kJolRoot,kSector,0x02,&dot,1);
    off+=VIMISOWriteDirRecord(jolRoot+off,kJolRoot,kSector,0x02,&dotdot,1);
    static const char kJolName[]="Autounattend.xml;1";
    const size_t kJolChars=sizeof(kJolName)-1;
    uint8_t jolIdent[64];
    for(size_t i=0;i<kJolChars;i++) {
        jolIdent[i*2]=0x00;
        jolIdent[i*2+1]=(uint8_t)kJolName[i];
    }
    VIMISOWriteDirRecord(jolRoot+off,kDataLBA,dataLen,0x00,jolIdent,(uint8_t)(kJolChars*2));

    uint8_t *jolPL=base+kJolPathL*kSector;
    jolPL[0]=1;jolPL[1]=0;VIMISOStoreLE32(jolPL+2,kJolRoot);VIMISOStoreLE16(jolPL+6,1);jolPL[8]=0;jolPL[9]=0;
    uint8_t *jolPM=base+kJolPathM*kSector;
    jolPM[0]=1;jolPM[1]=0;VIMISOStoreBE32(jolPM+2,kJolRoot);VIMISOStoreBE16(jolPM+6,1);jolPM[8]=0;jolPM[9]=0;

    // 6. Autounattend.xml Payload
    if(dataLen)memcpy(base+kDataLBA*kSector,xmlData.bytes,dataLen);
    return iso;
}

/// Writes the Win11 Autounattend.xml helper ISO atomically to `path`.
NS_INLINE BOOL VIMWriteWin11UnattendISO(NSString *path,NSError **error) {
    NSData *xmlData=[VIMWin11AutounattendXMLString() dataUsingEncoding:NSUTF8StringEncoding];
    NSData *isoData=VIMBuildSingleFileUnattendISOData(xmlData);
    return [isoData writeToFile:path options:NSDataWritingAtomic error:error];
}
