"""USB runtime checks. The native client talks to a scripted QMP peer, never a physical device."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest


SOURCE = Path(__file__).resolve().parents[1]
APP = SOURCE / "VirtualIntelMac"
HELPER = SOURCE / "USBHelper/main.m"
USBREDIR = SOURCE / "vendor/usbredir"
HOST = USBREDIR / "usbredirhost/usbredirhost.c"
DEPS = SOURCE / "Build/USBDeps-arm64/arm64"
OBJC = ["xcrun", "clang", "-fobjc-arc", "-fmodules", "-mmacosx-version-min=11.0",
        "-Wall", "-Werror", "-I", APP]
MACOS = sys.platform == "darwin"


def pinned_include(work: Path) -> Path:
    include = DEPS / "include/libusb-1.0"
    if (include / "libusb.h").is_file():
        return include
    with tarfile.open(SOURCE / "vendor/qemu-dependency-sources.tar.gz") as archive:
        header = archive.extractfile("libusb/libusb/libusb.h")
        (work / "libusb.h").write_bytes(header.read())
    return work


class USBRuntimeTests(unittest.TestCase):
    def test_private_mount_snapshots(self):
        for path in (HELPER, APP / "VIMHostUSB.m"):
            with self.subTest(file=path.name):
                code = path.read_text()
                self.assertNotRegex(code, r"\bgetmntinfo\s*\(")
                self.assertRegex(code, r"getmntinfo_r_np\(\s*&mounts,\s*MNT_NOWAIT\)")
                scan = code.split("getmntinfo_r_np(", 1)[1]
                self.assertIn("free(mounts);", scan)
                before, after = scan.split("free(mounts);", 1)
                self.assertIn("mounts[i].f_mntfromname", before)
                self.assertNotRegex(before, r"\b(return|continue|goto)\b")
                self.assertNotIn("mounts[", after)

    def test_console_authorization_and_branding(self):
        code = HELPER.read_text()
        policy = code.split("- (NSError *)consoleUserError", 1)[1].split("\n}", 1)[0]
        self.assertIn('stat("/dev/console",&console)||console.st_uid!=self.clientUID', re.sub(r"\s+", "", policy))
        self.assertIn("Sign in to this Mac before connecting USB devices.", policy)
        for name, operation in (("checkStorageInterface", "dispatch_async("), ("beginDevice", "ResolveDevice(")):
            method = code.split(f"- (void){name}:", 1)[1].split("\n}", 1)[0]
            self.assertIn(operation, method)
            self.assertRegex(method.split(operation)[0],
                             r"(\w+)\s*=\s*\[self consoleUserError\];\s*"
                             r"if\s*\(\1\)\s*\{\s*reply\(nil,\s*\1\);\s*return;")
        self.assertNotRegex(code, r"Virtual Intel Mac|virtual Mac\b")
        self.assertIn('"Virtual Aero Glass USB"', code)

    def test_session_verifies_guest_running_before_storage_unmount(self):
        session = (APP / "VIMSession.m").read_text()
        harness = session.split('if([command[@"Action"] isEqual:@"usb-disconnect"])', 1)[1].split('if([command[@"Action"] isEqual:@"insert-disc"])', 1)[0]
        self.assertIn("verifyGuestRunningWithControl:", harness)
        self.assertLess(harness.index("verifyGuestRunningWithControl:"), harness.index("VIMHostUSBStorageInfo"))
        toggle = session.split("- (void)toggleUSBDevice:(NSMenuItem *)sender", 1)[1].split("- (void)releaseUSBDisks:", 1)[0]
        self.assertGreaterEqual(toggle.count("verifyGuestRunningWithControl:"), 3)
        self.assertLess(toggle.index("verifyGuestRunningWithControl:"), toggle.index("VIMHostUSBStorageInfo"))
        after_request_access = toggle.split("requestAccess(^{", 1)[1]
        self.assertIn("verifyGuestRunningWithControl:", after_request_access)
        self.assertLess(
            after_request_access.index("verifyGuestRunningWithControl:"),
            after_request_access.index("releaseUSBDisks:"),
        )
        release = session.split("- (void)releaseUSBDisks:", 1)[1].split("- (void)releaseGuestKeys", 1)[0]
        self.assertIn("verifyGuestRunningWithControl:", release)

    @unittest.skipUnless(MACOS, "requires the macOS SDK")
    def test_objc_and_helper_build(self):
        subprocess.run([*OBJC, "-fsyntax-only", APP / "VIMUSBClient.m", APP / "VIMHostUSB.m",
                        APP / "VIMQMPConnection.m"], check=True)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            # The signing step normally supplies this header. Never install or start the helper.
            (work / "VIMUSBTrust.h").write_text(
                '#define VIM_USB_CLIENT_REQUIREMENT @"runtime-test"\n'
                '#define VIM_USB_SOURCE_HASH @"runtime-test"\n')
            includes = ["-I", work, "-I", pinned_include(work), "-I", HOST.parent,
                        "-I", USBREDIR / "usbredirparser"]
            # Compile the changed C source even if there is an older libusbredirhost.a in Build.
            (work / "config.h").write_text("#define USBREDIR_VISIBLE\n")
            obj = work / "usbredirhost.o"
            subprocess.run(["xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=11.0",
                            *includes, "-c", HOST, "-o", obj], check=True)
            libs = [DEPS / "lib/libusbredirparser.a", DEPS / "lib/libusb-1.0.a"]
            if all(lib.is_file() for lib in libs):
                subprocess.run([*OBJC, "-arch", "arm64", *includes, HELPER, obj, *libs,
                                "-framework", "Foundation", "-framework", "Security", "-framework", "IOKit",
                                "-framework", "CoreFoundation", "-lbsm", "-o", work / "helper"], check=True)
            else:
                subprocess.run([*OBJC, *includes, "-fsyntax-only", HELPER], check=True)

    @unittest.skipUnless(shutil.which("clang"), "requires clang")
    def test_pinned_libusb_super_plus_mapping(self):
        # Compile and run the production switch, including its preprocessor guards.
        code = HOST.read_text().split("static void usbredirhost_send_device_connect(struct usbredirhost *host)\n{")[1]
        switch = code[code.index("switch (speed)"):code.index("device_connect.device_class")]
        for name in ("LIBUSB_SPEED_SUPER_PLUS", "LIBUSB_SPEED_SUPER_PLUS_X2"):
            self.assertIn(f"case {name}:", switch)
        self.assertNotRegex(switch, r"#\s*if(?:def)?\s+(?:defined\s*\()?LIBUSB_SPEED_")
        probe = """
#include <libusb.h>
#include "usbredirproto.h"
static int classify(enum libusb_speed speed) {
    struct usb_redir_device_connect_header device_connect;
    """ + switch + """
    return device_connect.speed;
}
int main(void) {
    return classify(LIBUSB_SPEED_SUPER_PLUS) != usb_redir_speed_super ||
           classify(LIBUSB_SPEED_SUPER_PLUS_X2) != usb_redir_speed_super ||
           classify(LIBUSB_SPEED_SUPER) != usb_redir_speed_super ||
           classify(LIBUSB_SPEED_HIGH) != usb_redir_speed_high ||
           classify(LIBUSB_SPEED_UNKNOWN) != usb_redir_speed_unknown;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            subprocess.run(["clang", "-Wall", "-Werror", "-I", pinned_include(work),
                            "-I", USBREDIR / "usbredirparser", "-x", "c", "-", "-o", work / "speed"],
                           input=probe, text=True, check=True)
            subprocess.run([work / "speed"], check=True)


# Stub only the privileged helper. Exercise real VIMUSBClient socket setup, port selection,
# timer, teardown and VIMQMPConnection's normal request/event dispatch on the main queue.
CLIENT_PROBE = r"""
#import "VIMUSBClient.h"
#import "VIMQMPConnection.h"
#import <unistd.h>

@interface Helper : NSObject
@property int begun;
@property int ended;
@end
@implementation Helper
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *))handler { return self; }
- (void)beginDevice:(NSDictionary *)device listener:(NSFileHandle *)listener processID:(NSNumber *)pid
              reply:(void (^)(NSString *,NSError *))reply { self.begun++; reply(@"capture",nil); }
- (void)waitForCapture:(NSString *)session reply:(void (^)(NSError *))reply { reply(nil); }
- (void)endSession:(NSString *)session reply:(void (^)(void))reply {
    if ([session isEqual:@"capture"]) self.ended++;
    reply();
}
- (void)invalidate {}
@end

int main(int argc, const char **argv) { @autoreleasepool {
    NSString *directory = @(argv[1]), *profile = @(argv[2]);
    VIMQMPConnection *qmp = [[VIMQMPConnection alloc] initWithSocketPath:[directory stringByAppendingPathComponent:@"qmp"]];
    VIMUSBClient *client = [VIMUSBClient new];
    Helper *helper = [Helper new];
    [client setValue:helper forKey:@"connection"];
    [client setValue:@YES forKey:@"prepared"];
    client.useUSB2Only = [profile isEqual:@"ehci"];
    client.useXHCIOnly = [profile isEqual:@"windows"];
    client.useUSB2Storage = [profile isEqual:@"legacy"];
    NSDictionary *device = @{@"Identifier":@"usb01", @"LocationID":@1, @"VendorID":@2, @"ProductID":@3,
                             @"StorageInterface":@YES, @"ConnectionSpeed":@(atoi(argv[3]))};
    __weak VIMQMPConnection *control = qmp;
    __block int deletions = 0;
    qmp.lifecycleEventHandler = ^(NSDictionary *event) {
        if ([event[@"event"] isEqual:@"DEVICE_DELETED"]) {
            deletions++;
            [client deviceWasDeleted:event[@"data"][@"device"] control:control];
        }
        if ([event[@"event"] isEqual:@"SHUTDOWN"]) [client stop];
    };
    void (^report)(NSError *) = ^(NSError *error) {
        // Drain a deletion arriving after device_del's reply, then its queued chardev-remove.
        [qmp execute:@"query-status" arguments:@{} completion:^(id result,NSError *failure) {
            [qmp execute:@"query-status" arguments:@{} completion:^(id result,NSError *failure) {
                NSDictionary *state = @{@"error":error.localizedDescription ?: @"", @"begun":@(helper.begun),
                    @"ended":@(helper.ended), @"deletions":@(deletions),
                    @"sessions":@([[client valueForKey:@"sessions"] count]),
                    @"retiring":@([[client valueForKey:@"retiringCharacters"] count]),
                    @"unresolved":@([[client valueForKey:@"unresolvedCleanups"] count])};
                NSData *data = [NSJSONSerialization dataWithJSONObject:state options:0 error:NULL];
                [[NSFileHandle fileHandleWithStandardOutput] writeData:data];
                exit(0);
            }];
        }];
    };
    [qmp connectWithCompletion:^(NSError *failure) {
        if (failure) exit(2);
        [client connectDevice:device processID:getpid() directory:directory control:qmp completion:^(NSError *error) {
            if (error) {
                if (argc > 4 && strcmp(argv[4], "retry-unresolved") == 0) {
                    // Immediately retrying while cleanup is unresolved must fail without duplicate device_add.
                    [client connectDevice:device processID:getpid() directory:directory control:qmp completion:^(NSError *retryError) {
                        if (!retryError) exit(3);
                        // Wait for background reconciliation timer to complete after QMP recovers.
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2400 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                            report(retryError);
                        });
                    }];
                    return;
                }
                report(error);
            } else {
                [client disconnectDevice:@"usb01" control:qmp completion:report];
            }
        }];
    }];
    dispatch_main();
} }
"""


@unittest.skipUnless(MACOS, "requires the macOS SDK")
class USBClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.probe = Path(root.name) / "client"
        subprocess.run([*OBJC, APP / "VIMUSBClient.m", APP / "VIMQMPConnection.m",
                        APP / "VIMPrivilegedConnection.m", "-framework", "Cocoa", "-framework", "Security",
                        "-framework", "ServiceManagement", "-x", "objective-c", "-", "-o", cls.probe],
                       input=CLIENT_PROBE, text=True, check=True)

    def run_session(self, profile, speed, expected_ports, *, outcome="attach", late_event=False):
        bus = "usb.0" if profile in ("ehci", "legacy") else "xhci.0"
        ports, commands = [], []
        polls = 0
        owner_queries = 0
        del_attempts = 0
        rm_attempts = 0
        character = None
        with tempfile.TemporaryDirectory(dir="/tmp") as directory, socket.socket(socket.AF_UNIX) as server:
            path = Path(directory) / "qmp"
            server.bind(str(path))
            server.settimeout(25)
            server.listen()
            probe_cmd = [self.probe, directory, profile, str(speed)]
            if outcome in ("add-double-timeout", "reconcile-transient-errors", "post-attach-del-timeout"):
                probe_cmd.append("retry-unresolved")
            proc = subprocess.Popen(probe_cmd, stdout=subprocess.PIPE)
            try:
                peer, _ = server.accept()
                peer.settimeout(25)
                with peer, peer.makefile("rb") as requests:
                    def send(message):
                        peer.sendall(json.dumps(message).encode() + b"\r\n")

                    send({"QMP": {}})
                    deleted = {"event": "DEVICE_DELETED", "data": {"device": "usb01"}}
                    for line in requests:
                        request = json.loads(line)
                        command, args = request["execute"], request["arguments"]
                        commands.append(command)
                        self.assertLess(len(commands), 60, "unbounded port retries or QOM polling")
                        reply = {"return": {}}
                        if command == "query-status":
                            if outcome == "paused":
                                reply = {"return": {"running": False, "status": "paused"}}
                            else:
                                reply = {"return": {"running": True, "status": "running"}}
                        elif command == "chardev-add":
                            character = args["id"]
                            listener = Path(args["backend"]["data"]["addr"]["data"]["path"])
                            self.assertTrue(listener.is_socket())
                        elif command == "device_add":
                            ports.append(args["port"])
                            self.assertEqual(args["bus"], bus)
                            self.assertEqual(args["chardev"], character)
                            self.assertEqual(args["driver"], "usb-redir")
                            self.assertIs(args["bulk-only"], speed >= 4)
                            if outcome == "add-error":
                                reply = {"error": {"desc": "unexpected backend failure"}}
                            elif outcome in ("add-timeout-owned", "add-timeout-other", "add-double-timeout", "reconcile-transient-errors"):
                                # Hold reply past VIMQMPConnection's 5s transport timeout so the
                                # client sees an uncertain device_add outcome, then send the late reply.
                                time.sleep(5.4)
                            elif len(ports) < len(expected_ports) or outcome == "full":
                                reply = {"error": {"desc": f"usb port {ports[-1]} (bus {bus}) not found (in use?)"}}
                        elif command == "qom-get":
                            if args.get("property") == "chardev":
                                self.assertEqual(args, {"path": "/machine/peripheral/usb01", "property": "chardev"})
                                owner_queries += 1
                                if outcome == "add-double-timeout" and owner_queries == 1:
                                    # Consecutive timeout on the first ownership query; subsequent poll recovers.
                                    time.sleep(5.4)
                                if outcome == "reconcile-transient-errors" and del_attempts >= 2:
                                    reply = {"error": {"desc": "Device 'usb01' not found"}}
                                elif outcome in ("add-timeout-owned", "add-double-timeout", "reconcile-transient-errors", "post-attach-del-timeout"):
                                    reply = {"return": character}
                                else:
                                    reply = {"return": "char-other-device"}
                            else:
                                self.assertEqual(args, {"path": "/machine/peripheral/usb01", "property": "attached"})
                                polls += 1
                                if outcome in ("gone", "post-attach-del-timeout"):
                                    reply = {"error": {"desc": "Device not found"}}
                                elif outcome == "stop":
                                    send({"event": "SHUTDOWN"})
                                    reply = {"return": True}
                                elif outcome == "stall":
                                    # Hold the answer past the client's deadline but inside QMP's
                                    # five-second transport timeout. Cleanup must start independently.
                                    deadline = time.monotonic() + 4.5
                                    while listener.exists() and time.monotonic() < deadline:
                                        time.sleep(0.05)
                                    self.assertFalse(listener.exists())
                                    reply = {"return": True}
                                else:
                                    reply = {"return": outcome == "attach" and polls > 1}
                        elif command == "device_del":
                            self.assertEqual(args, {"id": "usb01"})
                            del_attempts += 1
                            if outcome == "gone":
                                reply = {"error": {"desc": "Device already gone"}}
                            elif outcome == "reconcile-transient-errors" and del_attempts == 1:
                                reply = {"error": {"desc": "Device 'usb01' is busy"}}
                            elif outcome == "post-attach-del-timeout" and del_attempts == 1:
                                time.sleep(5.4)
                            elif not late_event:
                                send(deleted)
                        elif command == "chardev-remove":
                            self.assertEqual(args, {"id": character})
                            rm_attempts += 1
                            if outcome == "reconcile-transient-errors" and rm_attempts == 1:
                                reply = {"error": {"desc": f"Chardev '{character}' is busy"}}
                        else:
                            self.assertEqual(command, "qmp_capabilities")
                        send({"id": request["id"], **reply})
                        if command == "device_del" and late_event:
                            send(deleted)
                output, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                proc.stdout.close()

            self.assertEqual(list(Path(directory).glob("usb-*")), [])
            state = json.loads(output)
            self.assertEqual(state["sessions"], 0)
            self.assertEqual(state["retiring"], 0)
            self.assertEqual(state["unresolved"], 0)
            if outcome == "paused":
                self.assertEqual(state["begun"], 0)
                self.assertEqual(state["ended"], 0)
                self.assertEqual(state["deletions"], 0)
                self.assertEqual(ports, [])
                self.assertNotIn("chardev-add", commands)
                self.assertNotIn("device_add", commands)
                self.assertNotIn("device_del", commands)
                self.assertNotIn("chardev-remove", commands)
                return state["error"], polls
            self.assertEqual(state["begun"], 1)
            self.assertEqual(state["deletions"], 0 if outcome in ("full", "add-error", "gone", "add-timeout-other") else 1)
            self.assertEqual(state["ended"], 0 if outcome == "stop" else 1)
            self.assertEqual(ports, [str(port) for port in expected_ports])
            self.assertEqual(commands.count("chardev-add"), 1)
            if outcome == "reconcile-transient-errors":
                self.assertEqual(commands.count("device_del"), 2)
                self.assertEqual(commands.count("chardev-remove"), 2)
                self.assertLess(commands.index("device_del"), commands.index("chardev-remove"))
                self.assertGreaterEqual(owner_queries, 3)
                return state["error"], polls
            if outcome == "post-attach-del-timeout":
                self.assertEqual(commands.count("device_del"), 2)
                self.assertEqual(commands.count("chardev-remove"), 1)
                self.assertLess(commands.index("device_del"), commands.index("chardev-remove"))
                self.assertGreaterEqual(owner_queries, 1)
                self.assertEqual(polls, 1)
                return state["error"], polls
            self.assertEqual(commands.count("chardev-remove"), 1)
            if outcome in ("full", "add-error", "add-timeout-other"):
                self.assertNotIn("device_del", commands)
                self.assertEqual(polls, 0)
            elif outcome in ("add-timeout-owned", "add-double-timeout"):
                self.assertEqual(commands.count("device_del"), 1)
                self.assertLess(commands.index("device_del"), commands.index("chardev-remove"))
                self.assertEqual(polls, 0)
                if outcome == "add-double-timeout":
                    self.assertGreaterEqual(owner_queries, 2)
            else:
                self.assertEqual(commands.count("device_del"), 1)
                self.assertLess(commands.index("device_del"), commands.index("chardev-remove"))
                self.assertGreater(polls, 0)
            if outcome == "attach":
                self.assertEqual(polls, 2)
                self.assertEqual(state["error"], "")
            return state["error"], polls

    def test_ports_attachment_and_device_deleted(self):
        # Windows xHCI reserves 1-3 for HID and 4-6 for AdditionalMedia slots,
        # so passthrough prefers ports 8 and 7 first before falling back.
        for profile, speed, ports, late in (
            ("windows", 6, [8, 7, 6, 5], True),
            ("windows", 3, [8, 7, 6, 5, 4], False),
            ("default", 5, [1, 2, 3, 4], False),
            ("legacy", 5, [1, 2, 3], False),
            ("ehci", 2, [1, 2, 3, 4, 5, 6], True),
        ):
            with self.subTest(profile=profile, speed=speed):
                self.run_session(profile, speed, ports, late_event=late)

    def test_port_exhaustion_and_non_port_error(self):
        for profile, ports in (("windows", [8, 7, 6, 5, 4, 3, 2, 1]), ("default", range(1, 5)),
                               ("ehci", range(1, 7))):
            with self.subTest(profile=profile):
                error, _ = self.run_session(profile, 6, ports, outcome="full")
                self.assertIn("USB ports are in use", error)
        error, _ = self.run_session("windows", 6, [8], outcome="add-error")
        self.assertEqual(error, "unexpected backend failure")

    def test_attachment_disappears_or_vm_stops(self):
        error, polls = self.run_session("windows", 5, [8], outcome="gone")
        self.assertIn("USB controller", error)
        self.assertEqual(polls, 1)
        error, polls = self.run_session("default", 4, [1], outcome="stop")
        self.assertIn("stopped", error)
        self.assertEqual(polls, 1)

    def test_rejected_attachment_times_out_and_rolls_back(self):
        start = time.monotonic()
        error, polls = self.run_session("windows", 6, [8], outcome="reject")
        elapsed = time.monotonic() - start
        self.assertIn("USB controller", error)
        self.assertGreater(polls, 1)
        self.assertLessEqual(polls, 32)
        self.assertGreaterEqual(elapsed, 2.9)
        self.assertLess(elapsed, 6)

    def test_stalled_qom_reply_cannot_resurrect_connection(self):
        error, polls = self.run_session("windows", 6, [8], outcome="stall")
        self.assertIn("USB controller", error)
        self.assertEqual(polls, 1)

    def test_paused_guest_rejected_before_capture(self):
        error, polls = self.run_session("windows", 6, [], outcome="paused")
        self.assertIn("Resume", error)
        self.assertEqual(polls, 0)
        session_code = (APP / "VIMSession.m").read_text()
        self.assertGreaterEqual(session_code.count("verifyGuestRunningWithControl:"), 4)

    def test_uncertain_device_add_reconciles_qom_ownership(self):
        error, _ = self.run_session("windows", 6, [8], outcome="add-timeout-owned")
        self.assertIn("timed out", error)
        error, _ = self.run_session("windows", 6, [8], outcome="add-timeout-other")
        self.assertIn("timed out", error)

    def test_consecutive_qmp_timeouts_retain_deferred_cleanup(self):
        error, _ = self.run_session("windows", 6, [8], outcome="add-double-timeout")
        self.assertIn("cleanup", error.lower())

    def test_reconciliation_retains_state_on_transient_del_and_chardev_errors(self):
        error, _ = self.run_session("windows", 6, [8], outcome="reconcile-transient-errors")
        self.assertIn("cleanup", error.lower())

    def test_post_attach_device_del_timeout_defers_cleanup(self):
        error, _ = self.run_session("windows", 6, [8], outcome="post-attach-del-timeout")
        self.assertIn("cleanup", error.lower())


BOOT_CLIENT_PROBE = r"""
#import "VIMUSBClient.h"
#import "VIMHostUSB.h"
#import "VIMQMPConnection.h"
#import <unistd.h>
#import <sys/socket.h>
#import <sys/un.h>

@interface BootHelper : NSObject
@property int begun;
@property int ended;
@property int mountedFailuresRemaining;
@property int workerMountedFailuresRemaining;
@property BOOL consumeListenerOnWorkerFailure;
@property int consumedListeners;
@property NSMutableArray<NSString *> *listenerPaths;
@property BOOL failCapture;
@property NSDictionary *lastIdentity;
@end
@implementation BootHelper
- (instancetype)init {
    if ((self = [super init])) _listenerPaths = [NSMutableArray array];
    return self;
}
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *))handler { return self; }
- (void)beginDevice:(NSDictionary *)device listener:(NSFileHandle *)listener processID:(NSNumber *)pid
              reply:(void (^)(NSString *,NSError *))reply {
    self.begun++;
    self.lastIdentity = device;
    struct sockaddr_un addr = {0};
    socklen_t len = sizeof(addr);
    NSString *sockPath = @"";
    if (listener && getsockname(listener.fileDescriptor, (struct sockaddr *)&addr, &len) == 0 && addr.sun_family == AF_UNIX) {
        sockPath = @(addr.sun_path);
        [self.listenerPaths addObject:sockPath];
    }
    if (self.mountedFailuresRemaining > 0) {
        self.mountedFailuresRemaining--;
        reply(nil, [NSError errorWithDomain:@"VirtualIntelMac.USB" code:3 userInfo:@{NSLocalizedDescriptionKey:@"Eject this device’s disks on this Mac before connecting it to the virtual machine."}]);
        return;
    }
    if (self.consumeListenerOnWorkerFailure && sockPath.length) {
        // Simulate QEMU connecting and the helper worker calling accept() on
        // the listener before discovering remounted storage, proving retry
        // truly creates and binds a fresh listener socket.
        int cli = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cli >= 0) {
            struct sockaddr_un target = {0};
            target.sun_family = AF_UNIX;
            strlcpy(target.sun_path, sockPath.fileSystemRepresentation, sizeof(target.sun_path));
            if (connect(cli, (struct sockaddr *)&target, sizeof(target)) == 0) {
                int accepted = accept(listener.fileDescriptor, NULL, NULL);
                if (accepted >= 0) {
                    self.consumedListeners++;
                    close(accepted);
                }
            }
            close(cli);
        }
    }
    reply(@"boot-capture",nil);
}
- (void)waitForCapture:(NSString *)session reply:(void (^)(NSError *))reply {
    if (self.workerMountedFailuresRemaining > 0) {
        self.workerMountedFailuresRemaining--;
        reply([NSError errorWithDomain:@"VirtualIntelMac.USB" code:3 userInfo:@{NSLocalizedDescriptionKey:@"Eject this device’s disks on this Mac before connecting it to the virtual machine."}]);
        return;
    }
    reply(self.failCapture ? [NSError errorWithDomain:@"VirtualIntelMac.USB" code:1 userInfo:@{NSLocalizedDescriptionKey:@"capture failed"}] : nil);
}
- (void)endSession:(NSString *)session reply:(void (^)(void))reply {
    if ([session isEqual:@"boot-capture"]) self.ended++;
    reply();
}
- (void)invalidate {}
@end

int main(int argc, const char **argv) { @autoreleasepool {
    NSString *directory = @(argv[1]);
    NSString *mode = @(argv[2]);
    if ([mode isEqual:@"identity-match"]) {
        NSDictionary *withSerial = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"ABC123", @"RegistryEntryID":@100};
        NSDictionary *sameSerialNewNode = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@" ABC123 ", @"RegistryEntryID":@200};
        NSDictionary *diffSerial = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"XYZ999", @"RegistryEntryID":@100};
        NSDictionary *missingSerial = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"", @"RegistryEntryID":@100};
        NSDictionary *noSerial = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"", @"RegistryEntryID":@500};
        NSDictionary *noSerialSameNode = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"", @"RegistryEntryID":@500};
        NSDictionary *noSerialSwappedNode = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x100, @"SerialNumber":@"", @"RegistryEntryID":@501};
        NSDictionary *diffRelease = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"DeviceRelease":@0x200, @"SerialNumber":@"ABC123", @"RegistryEntryID":@100};
        NSDictionary *state = @{
            @"sameSerialNewNode": @(VIMHostUSBDeviceMatchesPreserved(sameSerialNewNode, withSerial)),
            @"diffSerial": @(VIMHostUSBDeviceMatchesPreserved(diffSerial, withSerial)),
            @"missingSerial": @(VIMHostUSBDeviceMatchesPreserved(missingSerial, withSerial)),
            @"unexpectedSerial": @(VIMHostUSBDeviceMatchesPreserved(withSerial, noSerial)),
            @"noSerialSameNode": @(VIMHostUSBDeviceMatchesPreserved(noSerialSameNode, noSerial)),
            @"noSerialSwappedNode": @(VIMHostUSBDeviceMatchesPreserved(noSerialSwappedNode, noSerial)),
            @"diffRelease": @(VIMHostUSBDeviceMatchesPreserved(diffRelease, withSerial)),
        };
        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
        exit(0);
    }
    if ([mode isEqual:@"policy-and-recovery"]) {
        // 1. Metadata merge preserves storage interface and SuperSpeed when a
        //    transient post-teardown registry snapshot omits them.
        NSDictionary *preserved = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"StorageInterface":@YES, @"ConnectionSpeed":@4, @"SerialNumber":@"SER-1", @"DeviceRelease":@0x100, @"RegistryEntryID":@42};
        NSDictionary *transient = @{@"LocationID":@1, @"VendorID":@2, @"ProductID":@3, @"StorageInterface":@NO, @"ConnectionSpeed":@0, @"SerialNumber":@"SER-1"};
        NSDictionary *merged = VIMMergePreservedUSBDeviceMetadata(transient, preserved);
        // 2. Startup recovery classification distinguishes running, explicit
        //    prelaunch, and uncertain/unexpected states (e.g. io-error/paused).
        NSError *qmpRejected = [NSError errorWithDomain:@"VirtualIntelMac.Control" code:1 userInfo:@{NSLocalizedDescriptionKey:@"rejected"}];
        NSError *qmpUncertain = [NSError errorWithDomain:@"VirtualIntelMac.Control" code:3 userInfo:@{NSLocalizedDescriptionKey:@"uncertain"}];
        NSDictionary *state = @{
            @"mergedStorageInterface": @([merged[@"StorageInterface"] boolValue]),
            @"mergedConnectionSpeed": merged[@"ConnectionSpeed"] ?: @0,
            @"mergedRegistryEntryID": merged[@"RegistryEntryID"] ?: @0,
            @"statusRunning": @(VIMClassifyStartupQueryStatus(@{@"running":@YES, @"status":@"running"})),
            @"statusPrelaunch": @(VIMClassifyStartupQueryStatus(@{@"running":@NO, @"status":@"prelaunch"})),
            @"statusIOError": @(VIMClassifyStartupQueryStatus(@{@"running":@NO, @"status":@"io-error"})),
            @"statusPaused": @(VIMClassifyStartupQueryStatus(@{@"running":@NO, @"status":@"paused"})),
            @"statusMissingFields": @(VIMClassifyStartupQueryStatus(@{})),
            @"statusNonBoolRunning": @(VIMClassifyStartupQueryStatus(@{@"running":@0, @"status":@"prelaunch"})),
            @"contRejectedKeepsPrelaunch": @(VIMStartupContErrorKeepsConfirmedPrelaunch(qmpRejected)),
            @"contUncertainKeepsPrelaunch": @(VIMStartupContErrorKeepsConfirmedPrelaunch(qmpUncertain)),
        };
        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
        exit(0);
    }
    if ([mode isEqual:@"preflight-auth-behavior"]) {
        NSError *(^mkErr)(NSString *) = ^NSError *(NSString *msg) {
            return [NSError errorWithDomain:@"Test" code:1 userInfo:@{NSLocalizedDescriptionKey:msg}];
        };
        NSDictionary *(^runCase)(BOOL, NSArray<NSDictionary *> *, BOOL, BOOL, BOOL) = ^NSDictionary *(BOOL knownStorage, NSArray<NSDictionary *> *snapshots, BOOL authVerified, BOOL authFails, BOOL dropAliveDuringAuth) {
            __block NSUInteger snapIdx = 0;
            __block int authCalls = 0, releaseCalls = 0, captureCalls = 0, abortCalls = 0;
            __block BOOL alive = YES;
            VIMRunPreservedUSBStoragePreflight(
                knownStorage,
                ^BOOL{ return alive; },
                ^NSDictionary *(NSError **err) {
                    NSUInteger idx = snapIdx < snapshots.count ? snapIdx++ : snapshots.count - 1;
                    return snapshots[idx];
                },
                ^(void (^reply)(BOOL, NSError *)) {
                    authCalls++;
                    if (dropAliveDuringAuth) alive = NO;
                    reply(authVerified, authFails ? mkErr(@"denied") : nil);
                },
                ^(void (^reply)(NSError *)) {
                    releaseCalls++;
                    reply(nil);
                },
                ^NSError *{ return mkErr(@"stopped"); },
                ^NSError *{ return mkErr(@"protected"); },
                ^NSError *{ return mkErr(@"unverified"); },
                ^(void (^rel)(void (^)(NSError *))) {
                    (void)rel;
                    captureCalls++;
                },
                ^(NSString *reason) {
                    (void)reason;
                    abortCalls++;
                });
            return @{@"auth":@(authCalls), @"release":@(releaseCalls), @"capture":@(captureCalls), @"abort":@(abortCalls)};
        };
        NSDictionary *(^runRemountCase)(BOOL, BOOL) = ^NSDictionary *(BOOL authVerified, BOOL dropAliveDuringRelease) {
            __block int authCalls = 0, releaseCalls = 0, captureCalls = 0, retryPermitted = 0, retryDenied = 0;
            __block NSUInteger snapIdx = 0;
            __block BOOL alive = YES;
            NSDictionary *emptySnap = @{@"StorageInterface":@NO, @"Disks":@[], @"MountedVolumes":@[], @"Protected":@NO};
            NSDictionary *unmountedStorage = @{@"StorageInterface":@YES, @"Disks":@[@"disk4"], @"MountedVolumes":@[], @"Protected":@NO};
            NSDictionary *mountedStorage = @{@"StorageInterface":@YES, @"Disks":@[@"disk4"], @"MountedVolumes":@[@"/Volumes/USB"], @"Protected":@NO};
            NSArray *snaps = dropAliveDuringRelease ? @[emptySnap, emptySnap, mountedStorage] : @[emptySnap, emptySnap, unmountedStorage];
            VIMRunPreservedUSBStoragePreflight(
                NO,
                ^BOOL{ return alive; },
                ^NSDictionary *(NSError **err) {
                    NSUInteger idx = snapIdx < snaps.count ? snapIdx++ : snaps.count - 1;
                    return snaps[idx];
                },
                ^(void (^reply)(BOOL, NSError *)) { authCalls++; reply(authVerified, nil); },
                ^(void (^reply)(NSError *)) {
                    releaseCalls++;
                    if (dropAliveDuringRelease) alive = NO;
                    reply(nil);
                },
                ^NSError *{ return mkErr(@"stopped"); },
                ^NSError *{ return mkErr(@"protected"); },
                ^NSError *{ return mkErr(@"unverified"); },
                ^(void (^rel)(void (^)(NSError *))) {
                    captureCalls++;
                    rel(^(NSError *err) {
                        if (err) retryDenied++;
                        else retryPermitted++;
                    });
                },
                ^(NSString *reason) { (void)reason; });
            return @{@"auth":@(authCalls), @"release":@(releaseCalls), @"capture":@(captureCalls), @"retryPermitted":@(retryPermitted), @"retryDenied":@(retryDenied)};
        };
        NSDictionary *emptySnap = @{@"StorageInterface":@NO, @"Disks":@[], @"MountedVolumes":@[], @"Protected":@NO};
        NSDictionary *unmountedStorage = @{@"StorageInterface":@YES, @"Disks":@[@"disk4"], @"MountedVolumes":@[], @"Protected":@NO};
        NSDictionary *mountedStorage = @{@"StorageInterface":@YES, @"Disks":@[@"disk4"], @"MountedVolumes":@[@"/Volumes/USB"], @"Protected":@NO};
        NSDictionary *state = @{
            @"knownStorageEmptyUnverified": runCase(YES, @[emptySnap, emptySnap], NO, NO, NO),
            @"newlyVisibleUnmountedUnverified": runCase(NO, @[emptySnap, unmountedStorage], NO, NO, NO),
            @"newlyVisibleUnmountedVerified": runCase(NO, @[emptySnap, unmountedStorage], YES, NO, NO),
            @"mountedUnverified": runCase(YES, @[mountedStorage, mountedStorage], NO, NO, NO),
            @"mountedVerified": runCase(YES, @[mountedStorage, mountedStorage], YES, NO, NO),
            @"nonStorage": runCase(NO, @[emptySnap, emptySnap], NO, NO, NO),
            @"stoppedDuringAuth": runCase(YES, @[mountedStorage, mountedStorage], YES, NO, YES),
            @"remountRetryUnverified": runRemountCase(NO, NO),
            @"remountRetryVerified": runRemountCase(YES, NO),
            @"remountCancelDuringUnmount": runRemountCase(YES, YES),
        };
        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
        exit(0);
    }
    if ([mode isEqual:@"startup-coordinator-behavior"]) {
        NSError *(^mkCtrl)(NSInteger, NSString *) = ^NSError *(NSInteger code, NSString *msg) {
            return [NSError errorWithDomain:@"VirtualIntelMac.Control" code:code userInfo:@{NSLocalizedDescriptionKey:msg}];
        };
        // Scenario 1: cont rejected (code 1), then query-status probe fails -> clears confirmedPaused, no 2nd cont, no abort.
        __block int s1Cont = 0, s1Probe = 0, s1Running = 0, s1Abort = 0, s1Uncertain = 0;
        VIMCoordinatePausedStartup(
            NO, 1, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) { s1Cont++; done(nil, mkCtrl(1, @"rejected")); }
                else { s1Probe++; done(nil, mkCtrl(3, @"timeout")); }
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s1Running++; },
            ^(NSError *e){ (void)e; s1Abort++; },
            ^(NSError *e){ (void)e; s1Uncertain++; });

        // Scenario 2: cont rejected (code 1), then reconnect fails -> clears confirmedPaused, no 2nd cont, no abort.
        __block int s2Cont = 0, s2Reconn = 0, s2Abort = 0, s2Uncertain = 0;
        VIMCoordinatePausedStartup(
            NO, 1, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return NO; },
            ^(void (^done)(NSError *)) { s2Reconn++; done(mkCtrl(3, @"reconn failed")); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) { s2Cont++; done(nil, mkCtrl(1, @"rejected")); }
                else done(nil, mkCtrl(3, @"unexpected"));
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{},
            ^(NSError *e){ (void)e; s2Abort++; },
            ^(NSError *e){ (void)e; s2Uncertain++; });

        // Scenario 3: cont timeout (code 3), query-status returns io-error -> uncertain failure, no 2nd cont, no abort.
        __block int s3Cont = 0, s3Abort = 0, s3Uncertain = 0, s3Running = 0;
        VIMCoordinatePausedStartup(
            NO, 2, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) { s3Cont++; done(nil, mkCtrl(3, @"timeout")); }
                else done(@{@"running":@NO, @"status":@"io-error"}, nil);
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s3Running++; },
            ^(NSError *e){ (void)e; s3Abort++; },
            ^(NSError *e){ (void)e; s3Uncertain++; });

        // Scenario 4: cont timeout (code 3), query-status confirms running=YES -> guest running, no 2nd cont.
        __block int s4Cont = 0, s4Running = 0, s4Abort = 0, s4Uncertain = 0;
        VIMCoordinatePausedStartup(
            NO, 2, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) { s4Cont++; done(nil, mkCtrl(3, @"timeout")); }
                else done(@{@"running":@YES, @"status":@"running"}, nil);
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s4Running++; },
            ^(NSError *e){ (void)e; s4Abort++; },
            ^(NSError *e){ (void)e; s4Uncertain++; });

        // Scenario 5: cont timeout (code 3), query-status confirms prelaunch -> re-applies link down and retries cont -> succeeds.
        __block int s5Cont = 0, s5Link = 0, s5Running = 0, s5Abort = 0, s5Uncertain = 0;
        VIMCoordinatePausedStartup(
            YES, 2, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) {
                    s5Cont++;
                    if (s5Cont == 1) done(nil, mkCtrl(3, @"timeout"));
                    else done(@{}, nil);
                } else done(@{@"running":@NO, @"status":@"prelaunch"}, nil);
            },
            ^(void (^done)(NSError *)) { s5Link++; done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s5Running++; },
            ^(NSError *e){ (void)e; s5Abort++; },
            ^(NSError *e){ (void)e; s5Uncertain++; });

        // Scenario 6: VM named "-S" still gets a real -S option appended.
        NSMutableArray<NSString *> *argv = [NSMutableArray arrayWithObjects:@"-name", @"-S", @"-nodefaults", nil];
        BOOL hasStartPaused = NO;
        VIMEnsureStartPausedFlag(argv, &hasStartPaused);
        VIMEnsureStartPausedFlag(argv, &hasStartPaused);

        // Scenario 7: cont returns NSNull (non-dictionary) -> never treats as running; probes query-status instead.
        __block int s7Cont = 0, s7Probe = 0, s7Running = 0, s7Abort = 0, s7Uncertain = 0;
        VIMCoordinatePausedStartup(
            NO, 1, YES,
            ^BOOL{ return YES; }, ^BOOL{ return NO; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) { s7Cont++; done([NSNull null], nil); }
                else { s7Probe++; done(nil, mkCtrl(3, @"timeout")); }
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s7Running++; },
            ^(NSError *e){ (void)e; s7Abort++; },
            ^(NSError *e){ (void)e; s7Uncertain++; });

        // Scenario 8: shutdown requested during prelaunch -> never sends cont; aborts prelaunch with nil error.
        __block int s8Cont = 0, s8Running = 0, s8Abort = 0, s8AbortNil = 0, s8Uncertain = 0;
        VIMCoordinatePausedStartup(
            NO, 2, YES,
            ^BOOL{ return YES; }, ^BOOL{ return YES; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) s8Cont++;
                done(@{}, nil);
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s8Running++; },
            ^(NSError *e){ s8Abort++; if (!e) s8AbortNil++; },
            ^(NSError *e){ (void)e; s8Uncertain++; });

        // Scenario 9: cancellation toggled mid-flight during reconcileBootUSB -> never sends cont; aborts prelaunch with nil error.
        __block BOOL s9Stopping = NO;
        __block int s9Cont = 0, s9Running = 0, s9Abort = 0, s9AbortNil = 0;
        VIMCoordinatePausedStartup(
            NO, 2, YES,
            ^BOOL{ return YES; }, ^BOOL{ return s9Stopping; }, ^BOOL{ return YES; },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^done)(BOOL)) { s9Stopping = YES; done(NO); },
            ^(NSString *cmd, void (^done)(id, NSError *)) {
                if ([cmd isEqual:@"cont"]) s9Cont++;
                done(@{}, nil);
            },
            ^(void (^done)(NSError *)) { done(nil); },
            ^(void (^work)(void)) { work(); },
            ^NSError *{ return mkCtrl(3, @"unconfirmed"); },
            ^NSError *{ return mkCtrl(3, @"interrupted"); },
            ^NSError *(NSString *s){ return mkCtrl(1, s); },
            ^{ s9Running++; },
            ^(NSError *e){ s9Abort++; if (!e) s9AbortNil++; },
            ^(NSError *e){ (void)e; });

        // Scenario 10: set_link fails and reset is toggled during async USB rollback -> pendingBootUSBAttachments survives for relaunch.
        NSMutableArray *s10Pending = [NSMutableArray arrayWithObject:@{@"Identifier":@"usb01", @"Device":@{@"Name":@"USB"}}];
        __block BOOL s10Reset = NO;
        __block int s10RollbackCalls = 0, s10PendingDuringAbort = 0, s10PreservedAtEnd = 0;
        VIMHandleInitialNetworkLinkDownFailure(
            mkCtrl(1, @"set_link failed"),
            s10Pending,
            ^BOOL{ return VIMShouldPreserveResetOnPrelaunchAbort(s10Reset, NO); },
            ^(NSArray<NSDictionary *> *bootList, void (^done)(void)) {
                (void)bootList;
                s10RollbackCalls++;
                // Toggle intentional reset mid-rollback before abort completes.
                s10Reset = YES;
                s10PendingDuringAbort = (int)s10Pending.count;
                done();
            },
            ^(NSError *err) {
                (void)err;
                BOOL preserve = VIMShouldPreserveResetOnPrelaunchAbort(s10Reset, NO);
                if (!preserve) [s10Pending removeAllObjects];
                s10PreservedAtEnd = (int)s10Pending.count;
            });

        // Control for Scenario 10: set_link fails with no reset -> pendingBootUSBAttachments cleared in abortStartup.
        NSMutableArray *s10CtrlPending = [NSMutableArray arrayWithObject:@{@"Identifier":@"usb01", @"Device":@{@"Name":@"USB"}}];
        __block int s10CtrlEnd = -1;
        VIMHandleInitialNetworkLinkDownFailure(
            mkCtrl(1, @"set_link failed"),
            s10CtrlPending,
            ^BOOL{ return NO; },
            ^(NSArray<NSDictionary *> *bootList, void (^done)(void)) { (void)bootList; done(); },
            ^(NSError *err) {
                (void)err;
                [s10CtrlPending removeAllObjects];
                s10CtrlEnd = (int)s10CtrlPending.count;
            });

        NSDictionary *state = @{
            @"s1": @{@"cont":@(s1Cont), @"probe":@(s1Probe), @"running":@(s1Running), @"abort":@(s1Abort), @"uncertain":@(s1Uncertain)},
            @"s2": @{@"cont":@(s2Cont), @"reconn":@(s2Reconn), @"abort":@(s2Abort), @"uncertain":@(s2Uncertain)},
            @"s3": @{@"cont":@(s3Cont), @"running":@(s3Running), @"abort":@(s3Abort), @"uncertain":@(s3Uncertain)},
            @"s4": @{@"cont":@(s4Cont), @"running":@(s4Running), @"abort":@(s4Abort), @"uncertain":@(s4Uncertain)},
            @"s5": @{@"cont":@(s5Cont), @"link":@(s5Link), @"running":@(s5Running), @"abort":@(s5Abort), @"uncertain":@(s5Uncertain)},
            @"s7": @{@"cont":@(s7Cont), @"probe":@(s7Probe), @"running":@(s7Running), @"abort":@(s7Abort), @"uncertain":@(s7Uncertain)},
            @"s8": @{@"cont":@(s8Cont), @"running":@(s8Running), @"abort":@(s8Abort), @"abortNil":@(s8AbortNil), @"uncertain":@(s8Uncertain)},
            @"s9": @{@"cont":@(s9Cont), @"running":@(s9Running), @"abort":@(s9Abort), @"abortNil":@(s9AbortNil)},
            @"s10": @{@"rollback":@(s10RollbackCalls), @"pendingDuringAbort":@(s10PendingDuringAbort), @"preservedAtEnd":@(s10PreservedAtEnd), @"ctrlEnd":@(s10CtrlEnd)},
            @"preserveResetOnly": @(VIMShouldPreserveResetOnPrelaunchAbort(YES, NO)),
            @"preserveResetWithShutdown": @(VIMShouldPreserveResetOnPrelaunchAbort(YES, YES)),
            @"preserveNoReset": @(VIMShouldPreserveResetOnPrelaunchAbort(NO, NO)),
            @"dashSArgv": argv,
            @"dashSHasFlag": @(hasStartPaused),
        };
        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
        exit(0);
    }
    if ([mode isEqual:@"qmp-protocol-uncertainty"]) {
        VIMQMPConnection *qmp = [[VIMQMPConnection alloc] initWithSocketPath:[directory stringByAppendingPathComponent:@"qmp"]];
        [qmp connectWithCompletion:^(NSError *failure) {
            if (failure) exit(2);
            [qmp execute:@"cont" arguments:@{} completion:^(id r1, NSError *e1) {
                [qmp execute:@"cont" arguments:@{} completion:^(id r2, NSError *e2) {
                    [qmp execute:@"cont" arguments:@{} completion:^(id r3, NSError *e3) {
                        [qmp execute:@"cont" arguments:@{} completion:^(id r4, NSError *e4) {
                            [qmp execute:@"cont" arguments:@{} completion:^(id r5, NSError *e5) {
                                [qmp execute:@"cont" arguments:@{} completion:^(id r6, NSError *e6) {
                                    [qmp execute:@"cont" arguments:@{} completion:^(id r7, NSError *e7) {
                                        [qmp execute:@"cont" arguments:@{} completion:^(id r8, NSError *e8) {
                                            BOOL readyAfterOversize = qmp.isReady;
                                            NSDictionary *state = @{
                                                @"malformedCode": @(e1.code),
                                                @"mismatchIdCode": @(e2.code),
                                                @"incompleteCode": @(e3.code),
                                                @"nullErrorCode": @(e4.code),
                                                @"stringErrorCode": @(e5.code),
                                                @"explicitErrorCode": @(e6.code),
                                                @"explicitErrorDesc": e6.localizedDescription ?: @"",
                                                @"bothReturnAndErrorCode": @(e7.code),
                                                @"oversizeCode": @(e8.code),
                                                @"readyAfterOversize": @(readyAfterOversize),
                                            };
                                            [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                                            exit(0);
                                        }];
                                    }];
                                }];
                            }];
                        }];
                    }];
                }];
            }];
        }];
        dispatch_main();
    }
    if ([mode isEqual:@"qmp-epipe-shutdown"]) {
        VIMQMPConnection *qmp = [[VIMQMPConnection alloc] initWithSocketPath:[directory stringByAppendingPathComponent:@"qmp"]];
        __block NSMutableArray *events = [NSMutableArray array];
        qmp.lifecycleEventHandler = ^(NSDictionary *event) {
            [events addObject:event];
        };
        [qmp connectWithCompletion:^(NSError *failure) {
            if (failure) exit(2);
            // Give server a moment to queue SHUTDOWN and close the peer so the
            // next write fails with EPIPE while SHUTDOWN is still readable.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(150 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                [qmp execute:@"query-status" arguments:@{} completion:^(id res, NSError *err) {
                    [qmp drainLifecycleEventsAfterExitWithCompletion:^{
                        NSDictionary *state = @{
                            @"errorCode": @(err.code),
                            @"errorDomain": err.domain ?: @"",
                            @"errorDescription": err.localizedDescription ?: @"",
                            @"events": events,
                            @"isReady": @(qmp.isReady),
                        };
                        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                        exit(0);
                    }];
                }];
            });
        }];
        dispatch_main();
    }
    VIMQMPConnection *qmp = [[VIMQMPConnection alloc] initWithSocketPath:[directory stringByAppendingPathComponent:@"qmp"]];
    VIMUSBClient *client = [VIMUSBClient new];
    BootHelper *helper = [BootHelper new];
    helper.failCapture = [mode isEqual:@"capture-fail"];
    helper.mountedFailuresRemaining = ([mode isEqual:@"remount-retry"] || [mode isEqual:@"remount-retry-cancel"]) ? 1 : 0;
    helper.workerMountedFailuresRemaining = ([mode isEqual:@"worker-remount-retry"] || [mode isEqual:@"worker-remount-retry-cancel"]) ? 1 : 0;
    helper.consumeListenerOnWorkerFailure = ([mode isEqual:@"worker-remount-retry"] || [mode isEqual:@"worker-remount-retry-cancel"]);
    [client setValue:helper forKey:@"connection"];
    [client setValue:@YES forKey:@"prepared"];
    client.useXHCIOnly = YES;
    __block int releaseCalls = 0;
    __block NSArray *reconcileDropped = @[];
    __block BOOL reconcileUncertain = NO;

    NSDictionary *device = [mode isEqual:@"no-serial-ok"]
        ? @{@"Identifier":@"usb01", @"LocationID":@1, @"VendorID":@2, @"ProductID":@3,
            @"StorageInterface":@YES, @"ConnectionSpeed":@4, @"SerialNumber":@"", @"RegistryEntryID":@777}
        : @{@"Identifier":@"usb01", @"LocationID":@1, @"VendorID":@2, @"ProductID":@3,
            @"StorageInterface":@YES, @"ConnectionSpeed":@4, @"SerialNumber":@"SER-001", @"RegistryEntryID":@777};
    NSDictionary *occupied = [mode isEqual:@"ports-full"]
        ? @{@"xhci.0": [NSSet setWithArray:@[@"1",@"2",@"3",@"4",@"5",@"6",@"7",@"8"]]}
        : @{@"xhci.0": [NSSet setWithArray:@[@"1",@"2",@"3",@"4",@"8"]]};
    NSError *prepError = nil;
    NSDictionary *prepared = [client prepareBootDevice:device directory:directory occupiedPorts:occupied error:&prepError];
    if ([mode isEqual:@"ports-full"]) {
        NSDictionary *state = @{@"prepared": @(prepared != nil), @"error": prepError.localizedDescription ?: @""};
        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
        exit(0);
    }
    if (!prepared) exit(4);

    __weak VIMQMPConnection *control = qmp;
    qmp.lifecycleEventHandler = ^(NSDictionary *event) {
        if ([event[@"event"] isEqual:@"DEVICE_DELETED"]) {
            [client deviceWasDeleted:event[@"data"][@"device"] control:control];
        }
    };
    void (^report)(NSError *) = ^(NSError *error) {
        [qmp execute:@"query-status" arguments:@{} completion:^(id r1, NSError *e1) {
            [qmp execute:@"query-status" arguments:@{} completion:^(id r2, NSError *e2) {
                NSDictionary *state = @{
                    @"error": error.localizedDescription ?: @"",
                    @"errorDomain": error.domain ?: @"",
                    @"errorCode": @(error.code),
                    @"bus": prepared[@"Bus"] ?: @"",
                    @"port": prepared[@"Port"] ?: @"",
                    @"args": prepared[@"Arguments"] ?: @[],
                    @"begun": @(helper.begun),
                    @"ended": @(helper.ended),
                    @"consumedListeners": @(helper.consumedListeners),
                    @"listenerPaths": helper.listenerPaths ?: @[],
                    @"releaseCalls": @(releaseCalls),
                    @"reconcileDropped": reconcileDropped,
                    @"reconcileUncertain": @(reconcileUncertain),
                    @"serial": helper.lastIdentity[@"SerialNumber"] ?: @"",
                    @"registryEntryID": helper.lastIdentity[@"RegistryEntryID"] ?: @0,
                    @"sessions": @([[client valueForKey:@"sessions"] count]),
                    @"preparedCount": @([[client valueForKey:@"preparedBootDevices"] count]),
                    @"pending": @([[client valueForKey:@"pendingIdentifiers"] count]),
                    @"unresolved": @([[client valueForKey:@"unresolvedCleanups"] count]),
                };
                [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                exit(0);
            }];
        }];
    };

    [qmp connectWithCompletion:^(NSError *failure) {
        if (failure) exit(2);
        if ([mode isEqual:@"abort"]) {
            [client abortBootDevice:prepared control:qmp completion:^{ report(nil); }];
            return;
        }
        __block BOOL cancelAfterRelease = NO;
        BOOL isCancelMode = ([mode isEqual:@"remount-retry-cancel"] || [mode isEqual:@"worker-remount-retry-cancel"]);
        void (^releaseCb)(void (^)(NSError *)) = ([mode isEqual:@"remount-retry"] || [mode isEqual:@"worker-remount-retry"] || isCancelMode) ? ^(void (^done)(NSError *)) {
            releaseCalls++;
            if (isCancelMode) cancelAfterRelease = YES;
            done(nil);
        } : nil;
        [client completeBootDevice:prepared device:device processID:getpid() control:qmp releaseMountedStorage:releaseCb shouldAbort:isCancelMode ? ^BOOL{ return cancelAfterRelease; } : nil completion:^(NSError *error) {
            if ([mode isEqual:@"wait-attach-qmp-eof"] || [mode isEqual:@"wait-attach-stalled-qom"] || [mode isEqual:@"wait-attach-null-return"]) {
                NSDictionary *state = @{
                    @"error": error.localizedDescription ?: @"",
                    @"errorDomain": error.domain ?: @"",
                    @"errorCode": @(error.code),
                    @"begun": @(helper.begun),
                    @"ended": @(helper.ended),
                    @"sessions": @([[client valueForKey:@"sessions"] count]),
                    @"pending": @([[client valueForKey:@"pendingIdentifiers"] count]),
                };
                [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                exit(0);
            }
            if ([mode isEqual:@"reconcile-delayed-handshake"]) {
                // First attach verification hit QMP EOF; reconnect and
                // reconcile while the device finishes a delayed handshake.
                [qmp reconnectWithCompletion:^(NSError *reconnErr) {
                    if (reconnErr) exit(5);
                    [client reconcileBootDevices:@[@"usb01"] control:qmp resultCompletion:^(NSSet<NSString *> *dropped, BOOL transportUncertain) {
                        NSDictionary *state = @{
                            @"initialErrorCode": @(error.code),
                            @"reconcileDropped": dropped.allObjects ?: @[],
                            @"reconcileUncertain": @(transportUncertain),
                            @"ended": @(helper.ended),
                            @"sessions": @([[client valueForKey:@"sessions"] count]),
                        };
                        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                        exit(0);
                    }];
                }];
                return;
            }
            if (error) { report(error); return; }
            if ([mode isEqual:@"reconcile-dropped"] || [mode isEqual:@"reconcile-qmp-eof"] || [mode isEqual:@"reconcile-cleanup-eof"] || [mode isEqual:@"reconcile-null-return"]) {
                if ([mode isEqual:@"reconcile-qmp-eof"]) {
                    NSMutableDictionary *sessions = [client valueForKey:@"sessions"];
                    sessions[@"usb02"] = @{@"RootID":@"boot-capture-2", @"Character":@"char-usb02-test", @"Path":@""};
                }
                NSArray *ids = [mode isEqual:@"reconcile-qmp-eof"] ? @[@"usb01", @"usb02"] : @[@"usb01"];
                [client reconcileBootDevices:ids control:qmp resultCompletion:^(NSSet<NSString *> *dropped, BOOL transportUncertain) {
                    reconcileDropped = dropped.allObjects ?: @[];
                    reconcileUncertain = transportUncertain;
                    if ([mode isEqual:@"reconcile-qmp-eof"] || [mode isEqual:@"reconcile-cleanup-eof"] || [mode isEqual:@"reconcile-null-return"]) {
                        // Stream is intentionally closed by server; report immediately.
                        NSDictionary *state = @{
                            @"error": @"",
                            @"begun": @(helper.begun),
                            @"ended": @(helper.ended),
                            @"reconcileDropped": reconcileDropped,
                            @"reconcileUncertain": @(reconcileUncertain),
                            @"sessions": @([[client valueForKey:@"sessions"] count]),
                            @"unresolved": @([[client valueForKey:@"unresolvedCleanups"] count]),
                        };
                        [[NSFileHandle fileHandleWithStandardOutput] writeData:[NSJSONSerialization dataWithJSONObject:state options:0 error:NULL]];
                        exit(0);
                    }
                    report(nil);
                }];
                return;
            }
            [client disconnectDevice:@"usb01" control:qmp completion:report];
        }];
    }];
    dispatch_main();
} }
"""


@unittest.skipUnless(MACOS, "requires the macOS SDK")
class USBBootPersistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.probe = Path(root.name) / "boot_client"
        subprocess.run([*OBJC, APP / "VIMUSBClient.m", APP / "VIMQMPConnection.m",
                        APP / "VIMPrivilegedConnection.m", "-framework", "Cocoa", "-framework", "IOKit",
                        "-framework", "Security", "-framework", "ServiceManagement", "-x", "objective-c", "-",
                        "-o", cls.probe],
                       input=BOOT_CLIENT_PROBE, text=True, check=True)

    def test_helper_handoff_and_session_reboot_wiring(self):
        helper = HELPER.read_text()
        self.assertIn("busyWorkers", helper)
        self.assertIn("finishedGroup", helper)
        self.assertIn("dispatch_group_wait(retiring.finishedGroup", helper)
        self.assertIn("dispatch_group_leave(self.finishedGroup)", helper)
        # Console-user authorization must be re-checked after waiting for handoff.
        handoff_tail = helper.split("dispatch_group_wait(retiring.finishedGroup", 1)[1]
        self.assertIn("consoleUserError", handoff_tail)
        self.assertLess(handoff_tail.index("consoleUserError"), handoff_tail.index("ResolveDevice("))
        # Optional serial / registry-entry identity checks in ResolveDevice and preserved into resolved dict.
        self.assertIn("SerialNumber", helper)
        self.assertIn("RegistryEntryID", helper)
        resolve_fn = helper.split("static NSDictionary *ResolveDevice(", 1)[1].split("@interface VIMUSBWorker", 1)[0]
        self.assertIn('matched[@"SerialNumber"]=expectedSerial;', resolve_fn)
        self.assertIn('matched[@"RegistryEntryID"]=', resolve_fn)
        self.assertIn('@"SessionID":sessionID,', resolve_fn)
        self.assertIn("IOObjectRelease(device);\n        break;", resolve_fn)
        self.assertIn("VIMUSBErrorCodeMountedStorage", resolve_fn)
        # Missing/invalid Darwin sessionID fails closed instead of falling back to bus+address.
        self.assertIn("if(!NumberInRange(sessionID,UINT64_MAX)||sessionID.unsignedLongLongValue==0)", resolve_fn)
        self.assertIn("libusb_get_session_data(", helper)
        self.assertNotIn("(!expectedSession||libusb_get_session_data(", helper)
        # Worker marks itself retiring immediately upon entering finished: before libusb teardown.
        finished_block = helper.split("finished:\n", 1)[1].split("dispatch_group_leave(self.finishedGroup);", 1)[0]
        self.assertIn("[self cancel];", finished_block)
        self.assertLess(finished_block.index("[self cancel];"), finished_block.index("usbredirhost_close("))

        # No redundant IOObjectRetain on break in VIMHostUSBStorageInfo and
        # unsupported-only plugin results never report verifiedStorageAccess=YES.
        host_usb = (APP / "VIMHostUSB.m").read_text()
        self.assertNotIn("selected=service;IOObjectRetain(selected);break;", host_usb)
        self.assertIn("BOOL verifiedPlugin=NO;", host_usb)
        self.assertIn("completion(verifiedPlugin,nil);", host_usb)

        session = (APP / "VIMSession.m").read_text()
        self.assertIn("VIMOccupiedUSBPortsFromArguments", session)
        self.assertIn("VIMHostUSBDeviceMatchesPreserved", session)
        self.assertIn("waitForPreservedUSBDevice:", session)
        self.assertIn("preservedUSBDevices:", session)
        self.assertIn("prepareBootDevice:", session)
        self.assertIn("completeBootDevice:", session)
        self.assertIn("abortBootDevice:", session)
        self.assertIn("reconcileAttachedBootUSBDevicesWithResultCompletion:", session)
        self.assertIn("startupCoordinationPending", session)
        self.assertIn("abortFailedPausedStartupWithError:", session)
        self.assertIn("handleUncertainStartupRecoveryFailure:", session)
        self.assertIn("connectControlWithDeadline:", session)
        self.assertNotIn("verifyBootDeviceAttached:", session)
        # Snapshot attached USB devices before cleanUp during relaunch.
        term = session.split("self.task.terminationHandler=", 1)[1].split("if(![self.task launchAndReturnError:error])", 1)[0]
        self.assertIn("preservedUSB", term)
        self.assertLess(term.index("preservedUSB"), term.index("[session cleanUp]"))
        self.assertIn("preservedUSBDevices:preservedUSB", term)
        # Toolbar validation and action handlers both gate Pause during startup coordination.
        toolbar_val = session.split("- (BOOL)validateToolbarItem:(NSToolbarItem *)item", 1)[1].split("- (NSToolbarItem *)deviceToolbar:", 1)[0]
        self.assertIn("!self.startupCoordinationPending", toolbar_val)
        pause_fn = session.split("- (IBAction)pauseMachine:(id)sender", 1)[1].split("- (IBAction)resumeMachine:", 1)[0]
        resume_fn = session.split("- (IBAction)resumeMachine:(id)sender", 1)[1].split("- (BOOL)supportsRelativeMouse", 1)[0]
        self.assertIn("||self.startupCoordinationPending||", pause_fn)
        self.assertIn("||self.startupCoordinationPending||", resume_fn)
        paused_startup = session.split("- (void)completePausedStartupWithNetworkDisconnected:", 1)[1].split("- (void)toggleUSBDevice:", 1)[0]
        self.assertIn("startBootMenuKeyInjection", paused_startup)
        self.assertIn("reconcilePostResumeBootUSBWithRemainingAttempts:", paused_startup)
        self.assertIn("VIMCoordinatePausedStartup(", paused_startup)
        self.assertIn("handleUncertainStartupRecoveryFailure:", paused_startup)
        # set_link failure must roll back CLI QEMU USB devices without prematurely
        # clearing pendingBootUSBAttachments, and terminate stranded prelaunch launch.
        connect_cb = session.split("[self connectControlWithCompletion:", 1)[1].split("- (void)connectControlWithCompletion:", 1)[0]
        set_link_branch = connect_cb.split("applyInitialNetworkLinkDownWithRemainingAttempts:", 1)[1].split("attachBootUSBThenResume();", 1)[0]
        self.assertIn("VIMHandleInitialNetworkLinkDownFailure(", set_link_branch)
        self.assertIn("abortBootUSBDevices:", set_link_branch)
        self.assertIn("abortFailedPausedStartupWithError:", set_link_branch)
        self.assertNotIn("pendingBootUSBAttachments=nil;", set_link_branch)
        # Restart storage flow delegates to VIMRunPreservedUSBStoragePreflight with positive authorization.
        attach_fn = session.split("- (void)attachBootUSBDevices:", 1)[1].split("- (void)reconcileAttachedBootUSBDevicesWithResultCompletion:", 1)[0]
        self.assertIn("VIMRunPreservedUSBStoragePreflight(", attach_fn)
        self.assertIn("VIMHostRequestUSBStorageAccessWithResult", attach_fn)
        self.assertIn("VIMHostReleaseUSBDisks", attach_fn)
        self.assertIn("releaseMountedStorage:", attach_fn)
        self.assertIn("VIMEnsureStartPausedFlag(", session)
        self.assertNotIn('[updated containsObject:@"-S"]', session)
        self.assertIn("forceRecovery:YES", session)
        self.assertIn("session.shutdownButton.enabled=(failure==nil)&&!launchPausedAtStart;", session)
        shutdown_fn = session.split("- (void)shutdown:(id)sender", 1)[1].split("- (void)forceStop:(id)sender", 1)[0]
        self.assertIn("||self.startupCoordinationPending", shutdown_fn)
        abort_fn = session.split("- (void)abortFailedPausedStartupWithError:(NSError *)error", 1)[1].split("- (void)handleUncertainStartupRecoveryFailure:", 1)[0]
        self.assertIn("VIMShouldPreserveResetOnPrelaunchAbort(self.forceResetRequested,self.shutdownRequested)", abort_fn)
        self.assertIn("if(!preserveRequestedReset)", abort_fn)
        self.assertIn("shouldAbort:^BOOL{", attach_fn)

    def test_preserved_usb_identity_matching(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            out = subprocess.check_output([self.probe, directory, "identity-match"], timeout=10)
            state = json.loads(out)
            self.assertTrue(state["sameSerialNewNode"])
            self.assertFalse(state["diffSerial"])
            self.assertFalse(state["missingSerial"])
            self.assertFalse(state["unexpectedSerial"])
            self.assertTrue(state["noSerialSameNode"])
            self.assertFalse(state["noSerialSwappedNode"])
            self.assertFalse(state["diffRelease"])

            pol = json.loads(subprocess.check_output([self.probe, directory, "policy-and-recovery"], timeout=10))
            self.assertTrue(pol["mergedStorageInterface"])
            self.assertEqual(pol["mergedConnectionSpeed"], 4)
            self.assertEqual(pol["mergedRegistryEntryID"], 42)
            self.assertEqual(pol["statusRunning"], 0)
            self.assertEqual(pol["statusPrelaunch"], 1)
            self.assertEqual(pol["statusIOError"], 2)
            self.assertEqual(pol["statusPaused"], 2)
            self.assertEqual(pol["statusMissingFields"], 2)
            self.assertEqual(pol["statusNonBoolRunning"], 2)
            self.assertTrue(pol["contRejectedKeepsPrelaunch"])
            self.assertFalse(pol["contUncertainKeepsPrelaunch"])

            preflight = json.loads(subprocess.check_output([self.probe, directory, "preflight-auth-behavior"], timeout=10))
            self.assertEqual(preflight["knownStorageEmptyUnverified"], {"auth": 1, "release": 0, "capture": 0, "abort": 1})
            self.assertEqual(preflight["newlyVisibleUnmountedUnverified"], {"auth": 1, "release": 0, "capture": 0, "abort": 1})
            self.assertEqual(preflight["newlyVisibleUnmountedVerified"], {"auth": 1, "release": 0, "capture": 1, "abort": 0})
            self.assertEqual(preflight["mountedUnverified"], {"auth": 1, "release": 0, "capture": 0, "abort": 1})
            self.assertEqual(preflight["mountedVerified"], {"auth": 1, "release": 1, "capture": 1, "abort": 0})
            self.assertEqual(preflight["nonStorage"], {"auth": 0, "release": 0, "capture": 1, "abort": 0})
            self.assertEqual(preflight["stoppedDuringAuth"], {"auth": 1, "release": 0, "capture": 0, "abort": 1})
            self.assertEqual(preflight["remountRetryUnverified"], {"auth": 1, "release": 0, "capture": 1, "retryPermitted": 0, "retryDenied": 1})
            self.assertEqual(preflight["remountRetryVerified"], {"auth": 1, "release": 0, "capture": 1, "retryPermitted": 1, "retryDenied": 0})
            self.assertEqual(preflight["remountCancelDuringUnmount"], {"auth": 1, "release": 1, "capture": 1, "retryPermitted": 0, "retryDenied": 1})

            coord = json.loads(subprocess.check_output([self.probe, directory, "startup-coordinator-behavior"], timeout=10))
            self.assertEqual(coord["s1"], {"cont": 1, "probe": 1, "running": 0, "abort": 0, "uncertain": 1})
            self.assertEqual(coord["s2"], {"cont": 1, "reconn": 1, "abort": 0, "uncertain": 1})
            self.assertEqual(coord["s3"], {"cont": 1, "running": 0, "abort": 0, "uncertain": 1})
            self.assertEqual(coord["s4"], {"cont": 1, "running": 1, "abort": 0, "uncertain": 0})
            self.assertEqual(coord["s5"], {"cont": 2, "link": 1, "running": 1, "abort": 0, "uncertain": 0})
            self.assertEqual(coord["s7"], {"cont": 1, "probe": 1, "running": 0, "abort": 0, "uncertain": 1})
            self.assertEqual(coord["s8"], {"cont": 0, "running": 0, "abort": 1, "abortNil": 1, "uncertain": 0})
            self.assertEqual(coord["s9"], {"cont": 0, "running": 0, "abort": 1, "abortNil": 1})
            self.assertEqual(coord["s10"], {"rollback": 1, "pendingDuringAbort": 1, "preservedAtEnd": 1, "ctrlEnd": 0})
            self.assertTrue(coord["preserveResetOnly"])
            self.assertFalse(coord["preserveResetWithShutdown"])
            self.assertFalse(coord["preserveNoReset"])
            self.assertEqual(coord["dashSArgv"], ["-name", "-S", "-nodefaults", "-S"])
            self.assertTrue(coord["dashSHasFlag"])

    def run_boot_probe(self, mode):
        commands = []
        character = None
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            if mode == "ports-full":
                out = subprocess.check_output([self.probe, directory, mode], timeout=10)
                self.assertEqual(list(Path(directory).glob("usb-*")), [])
                return json.loads(out), commands
            with socket.socket(socket.AF_UNIX) as server:
                path = Path(directory) / "qmp"
                server.bind(str(path))
                server.settimeout(15)
                server.listen()
                proc = subprocess.Popen([self.probe, directory, mode], stdout=subprocess.PIPE)
                try:
                    def serve_connection(conn_index):
                        nonlocal character
                        peer, _ = server.accept()
                        peer.settimeout(15)
                        with peer, peer.makefile("rb") as requests:
                            def send(msg):
                                peer.sendall(json.dumps(msg).encode() + b"\r\n")
                            send({"QMP": {}})
                            qom_gets = 0
                            cont_calls = 0
                            for line in requests:
                                req = json.loads(line)
                                cmd, args = req["execute"], req["arguments"]
                                commands.append(cmd)
                                reply = {"return": {}}
                                if mode == "qmp-protocol-uncertainty" and cmd == "cont":
                                    cont_calls += 1
                                    if cont_calls == 1:
                                        peer.sendall(b"not-valid-json\r\n")
                                        continue
                                    if cont_calls == 2:
                                        send({"id": req["id"] + 99, "return": {}})
                                        continue
                                    if cont_calls == 3:
                                        send({"id": req["id"]})
                                        continue
                                    if cont_calls == 4:
                                        send({"id": req["id"], "error": None})
                                        continue
                                    if cont_calls == 5:
                                        send({"id": req["id"], "error": "bad"})
                                        continue
                                    if cont_calls == 6:
                                        send({"id": req["id"], "error": {"class": "GenericError", "desc": "Command rejected"}})
                                        continue
                                    if cont_calls == 7:
                                        send({"id": req["id"], "return": {}, "error": {"class": "GenericError", "desc": "Contradictory"}})
                                        continue
                                    # Oversized unterminated line (>1 MiB) must mark streamBroken and discard buffer.
                                    peer.sendall(b"x" * (1024 * 1024 + 64))
                                    continue
                                if cmd == "qom-get":
                                    self.assertEqual(args, {"path": "/machine/peripheral/usb01", "property": "attached"})
                                    qom_gets += 1
                                    if mode == "wait-attach-qmp-eof":
                                        break
                                    if mode == "wait-attach-stalled-qom":
                                        # Stall longer than both 3s attach timer and 5s QMP timeout.
                                        time.sleep(5.6)
                                        break
                                    if mode == "wait-attach-null-return":
                                        reply = {"return": None}
                                    elif mode == "reconcile-null-return" and qom_gets >= 2:
                                        reply = {"return": None}
                                    elif mode == "reconcile-delayed-handshake":
                                        if conn_index == 0:
                                            break
                                        # Second connection after QMP reconnect: first 2 polls report
                                        # attached=False while delayed usb_redir_hello finishes, 3rd True.
                                        reply = {"return": qom_gets >= 3}
                                    elif mode == "reconcile-qmp-eof" and qom_gets >= 2:
                                        # Abruptly drop QMP stream during reconciliation.
                                        break
                                    else:
                                        # In reconcile-dropped / reconcile-cleanup-eof mode, first qom-get succeeds
                                        # (initial attach), second qom-get reports False.
                                        reply = {"return": False if (mode in ("reconcile-dropped", "reconcile-cleanup-eof") and qom_gets >= 2) else True}
                                elif cmd == "device_del":
                                    self.assertEqual(args, {"id": "usb01"})
                                    if mode == "reconcile-cleanup-eof":
                                        # Drop QMP stream during final cleanup command.
                                        break
                                    send({"event": "DEVICE_DELETED", "data": {"device": "usb01"}})
                                elif cmd == "chardev-remove":
                                    character = args["id"]
                                elif cmd == "chardev-add":
                                    character = args["id"]
                                send({"id": req["id"], **reply})
                                if mode == "qmp-epipe-shutdown" and cmd == "qmp_capabilities":
                                    # Queue guest-reset SHUTDOWN and close the peer so the
                                    # client's next write fails with EPIPE while SHUTDOWN
                                    # remains buffered for reading.
                                    send({"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-reset"}})
                                    break

                    serve_connection(0)
                    if mode == "reconcile-delayed-handshake":
                        serve_connection(1)
                    out, _ = proc.communicate(timeout=10)
                    self.assertEqual(proc.returncode, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()
                    proc.stdout.close()
            self.assertEqual(list(Path(directory).glob("usb-*")), [])
            return json.loads(out), commands, character

    def test_boot_prepare_capture_verify_and_disconnect(self):
        state, commands, character = self.run_boot_probe("ok")
        self.assertEqual(state["error"], "")
        self.assertEqual(state["bus"], "xhci.0")
        self.assertEqual(state["port"], "7")
        self.assertEqual(state["begun"], 1)
        self.assertEqual(state["ended"], 1)
        self.assertEqual(state["serial"], "SER-001")
        self.assertEqual(state["registryEntryID"], 0)
        self.assertEqual(state["sessions"], 0)
        self.assertEqual(state["preparedCount"], 0)
        self.assertEqual(state["pending"], 0)
        self.assertEqual(state["unresolved"], 0)
        self.assertIn("-chardev", state["args"])
        self.assertIn("-device", state["args"])
        self.assertTrue(any("usb-redir,id=usb01," in a and "port=7" in a and "bulk-only=true" in a for a in state["args"]))
        self.assertIn("qom-get", commands)
        self.assertIn("device_del", commands)
        self.assertIn("chardev-remove", commands)
        self.assertTrue(character.startswith("char-usb01-"))

        no_serial, _, _ = self.run_boot_probe("no-serial-ok")
        self.assertEqual(no_serial["error"], "")
        self.assertEqual(no_serial["serial"], "")
        self.assertEqual(no_serial["registryEntryID"], 777)

    def test_boot_capture_failure_rolls_back_qemu_device(self):
        state, commands, character = self.run_boot_probe("capture-fail")
        self.assertEqual(state["error"], "capture failed")
        self.assertEqual(state["begun"], 1)
        self.assertEqual(state["ended"], 1)
        self.assertEqual(state["sessions"], 0)
        self.assertEqual(state["preparedCount"], 0)
        self.assertEqual(state["pending"], 0)
        self.assertEqual(state["unresolved"], 0)
        self.assertIn("device_del", commands)
        self.assertIn("chardev-remove", commands)
        self.assertLess(commands.index("device_del"), commands.index("chardev-remove"))
        self.assertTrue(character.startswith("char-usb01-"))

    def test_boot_abort_removes_cli_device_without_helper(self):
        state, commands, character = self.run_boot_probe("abort")
        self.assertEqual(state["error"], "")
        self.assertEqual(state["begun"], 0)
        self.assertEqual(state["ended"], 0)
        self.assertEqual(state["sessions"], 0)
        self.assertEqual(state["preparedCount"], 0)
        self.assertEqual(state["pending"], 0)
        self.assertIn("device_del", commands)
        self.assertIn("chardev-remove", commands)
        self.assertTrue(character.startswith("char-usb01-"))

    def test_boot_prepare_port_exhaustion(self):
        state, _ = self.run_boot_probe("ports-full")
        self.assertFalse(state["prepared"])
        self.assertIn("USB ports are in use", state["error"])

    def test_boot_remount_retry_and_reconcile_dropped(self):
        state, commands, character = self.run_boot_probe("remount-retry")
        self.assertEqual(state["error"], "")
        self.assertEqual(state["begun"], 2)
        self.assertEqual(state["releaseCalls"], 1)
        self.assertEqual(state["ended"], 1)
        self.assertEqual(state["sessions"], 0)
        self.assertIn("device_del", commands)
        self.assertTrue(character.startswith("char-usb01-"))

        rec, rec_cmds, rec_char = self.run_boot_probe("reconcile-dropped")
        self.assertEqual(rec["error"], "")
        self.assertEqual(rec["reconcileDropped"], ["usb01"])
        self.assertFalse(rec["reconcileUncertain"])
        self.assertEqual(rec["begun"], 1)
        self.assertEqual(rec["ended"], 1)
        self.assertEqual(rec["sessions"], 0)
        self.assertIn("device_del", rec_cmds)
        self.assertIn("chardev-remove", rec_cmds)
        self.assertTrue(rec_char.startswith("char-usb01-"))

        w_retry, w_cmds, w_char = self.run_boot_probe("worker-remount-retry")
        self.assertEqual(w_retry["error"], "")
        self.assertEqual(w_retry["begun"], 2)
        self.assertEqual(w_retry["consumedListeners"], 2)
        self.assertEqual(len(w_retry["listenerPaths"]), 2)
        self.assertNotEqual(w_retry["listenerPaths"][0], w_retry["listenerPaths"][1])
        self.assertEqual(w_retry["releaseCalls"], 1)
        self.assertEqual(w_retry["ended"], 2)
        self.assertEqual(w_retry["sessions"], 0)
        self.assertIn("chardev-add", w_cmds)
        self.assertIn("device_add", w_cmds)
        self.assertTrue(w_char.startswith("char-usb01-"))

        c_retry, c_cmds, _ = self.run_boot_probe("remount-retry-cancel")
        self.assertIn("stopped", c_retry["error"].lower())
        self.assertEqual(c_retry["begun"], 1)
        self.assertEqual(c_retry["releaseCalls"], 1)
        self.assertEqual(c_retry["sessions"], 0)
        self.assertIn("device_del", c_cmds)

        cw_retry, cw_cmds, _ = self.run_boot_probe("worker-remount-retry-cancel")
        self.assertIn("stopped", cw_retry["error"].lower())
        self.assertEqual(cw_retry["begun"], 1)
        self.assertEqual(cw_retry["releaseCalls"], 1)
        self.assertEqual(cw_retry["ended"], 1)
        self.assertEqual(cw_retry["sessions"], 0)
        self.assertNotIn("chardev-add", cw_cmds)
        self.assertNotIn("device_add", cw_cmds)

        eof_rec, _, _ = self.run_boot_probe("reconcile-qmp-eof")
        self.assertEqual(eof_rec["error"], "")
        self.assertTrue(eof_rec["reconcileUncertain"])
        self.assertEqual(eof_rec["reconcileDropped"], [])
        self.assertEqual(eof_rec["ended"], 0)
        self.assertEqual(eof_rec["sessions"], 2)

        cleanup_eof, _, _ = self.run_boot_probe("reconcile-cleanup-eof")
        self.assertEqual(cleanup_eof["error"], "")
        self.assertTrue(cleanup_eof["reconcileUncertain"])
        self.assertEqual(cleanup_eof["reconcileDropped"], ["usb01"])
        self.assertEqual(cleanup_eof["unresolved"], 1)

        attach_eof, attach_eof_cmds, _ = self.run_boot_probe("wait-attach-qmp-eof")
        self.assertEqual(attach_eof["errorDomain"], "VirtualIntelMac.Control")
        self.assertEqual(attach_eof["errorCode"], 3)
        self.assertEqual(attach_eof["sessions"], 1)
        self.assertEqual(attach_eof["ended"], 0)
        self.assertNotIn("device_del", attach_eof_cmds)
        self.assertNotIn("chardev-remove", attach_eof_cmds)

        attach_stall, attach_stall_cmds, _ = self.run_boot_probe("wait-attach-stalled-qom")
        self.assertEqual(attach_stall["errorDomain"], "VirtualIntelMac.Control")
        self.assertEqual(attach_stall["errorCode"], 3)
        self.assertEqual(attach_stall["sessions"], 1)
        self.assertEqual(attach_stall["ended"], 0)
        self.assertNotIn("device_del", attach_stall_cmds)
        self.assertNotIn("chardev-remove", attach_stall_cmds)

        attach_null, attach_null_cmds, _ = self.run_boot_probe("wait-attach-null-return")
        self.assertEqual(attach_null["errorDomain"], "VirtualIntelMac.Control")
        self.assertEqual(attach_null["errorCode"], 3)
        self.assertEqual(attach_null["sessions"], 1)
        self.assertEqual(attach_null["ended"], 0)
        self.assertNotIn("device_del", attach_null_cmds)
        self.assertNotIn("chardev-remove", attach_null_cmds)

        rec_null, rec_null_cmds, _ = self.run_boot_probe("reconcile-null-return")
        self.assertEqual(rec_null["error"], "")
        self.assertTrue(rec_null["reconcileUncertain"])
        self.assertEqual(rec_null["reconcileDropped"], [])
        self.assertEqual(rec_null["sessions"], 1)
        self.assertEqual(rec_null["ended"], 0)
        self.assertNotIn("device_del", rec_null_cmds)

        delayed_rec, delayed_cmds, _ = self.run_boot_probe("reconcile-delayed-handshake")
        self.assertEqual(delayed_rec["initialErrorCode"], 3)
        self.assertEqual(delayed_rec["reconcileDropped"], [])
        self.assertFalse(delayed_rec["reconcileUncertain"])
        self.assertEqual(delayed_rec["sessions"], 1)
        self.assertEqual(delayed_rec["ended"], 0)
        self.assertNotIn("device_del", delayed_cmds)

        proto, _, _ = self.run_boot_probe("qmp-protocol-uncertainty")
        self.assertEqual(proto["malformedCode"], 3)
        self.assertEqual(proto["mismatchIdCode"], 3)
        self.assertEqual(proto["incompleteCode"], 3)
        self.assertEqual(proto["nullErrorCode"], 3)
        self.assertEqual(proto["stringErrorCode"], 3)
        self.assertEqual(proto["explicitErrorCode"], 1)
        self.assertEqual(proto["explicitErrorDesc"], "Command rejected")
        self.assertEqual(proto["bothReturnAndErrorCode"], 3)
        self.assertEqual(proto["oversizeCode"], 3)
        self.assertFalse(proto["readyAfterOversize"])

        epipe_state, _, _ = self.run_boot_probe("qmp-epipe-shutdown")
        self.assertEqual(epipe_state["errorDomain"], "VirtualIntelMac.Control")
        self.assertEqual(epipe_state["errorCode"], 3)
        self.assertEqual(epipe_state["errorDescription"], "Could not send a virtual machine command.")
        self.assertFalse(epipe_state["isReady"])
        shutdown_events = [e for e in epipe_state["events"] if e.get("event") == "SHUTDOWN"]
        self.assertEqual(len(shutdown_events), 1)
        self.assertEqual(shutdown_events[0].get("data", {}).get("reason"), "guest-reset")

    def test_live_qemu_pre_cont_usb_attach_and_paused_rollback(self):
        qemu = SOURCE / "Build/QEMU-arm64/qemu-system-x86_64"
        if not qemu.is_file():
            self.skipTest("built qemu-system-x86_64 not present")

        def run_qemu_case(attach_before_cont: bool):
            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                qmp_path = Path(directory) / "qmp.sock"
                usb_path = Path(directory) / "usb.sock"
                debug_path = Path(directory) / "seabios.log"
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(usb_path))
                srv.listen(1)
                srv.settimeout(5)
                cmd = [
                    str(qemu), "-nodefaults", "-display", "none", "-S",
                    "-machine", "q35", "-accel", "tcg", "-m", "128",
                    "-device", "qemu-xhci,id=xhci,p2=8,p3=8",
                    "-chardev", f"socket,id=chr0,path={usb_path},server=off",
                    "-device", "usb-redir,id=usb0,chardev=chr0,bus=xhci.0,port=8,bulk-only=true",
                    "-qmp", f"unix:{qmp_path},server=on,wait=off",
                ]
                if attach_before_cont:
                    cmd += ["-chardev", f"file,id=dbg,path={debug_path}", "-device", "isa-debugcon,iobase=0x402,chardev=dbg"]
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                conn = None
                qmp = None
                qmp_f = None
                stop_msc = threading.Event()
                msc_thread = None
                try:
                    conn, _ = srv.accept()
                    conn.settimeout(3)
                    deadline = time.monotonic() + 10
                    while not qmp_path.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    qmp.settimeout(5)
                    qmp.connect(str(qmp_path))
                    qmp_f = qmp.makefile("rwb", buffering=0)

                    def qmp_cmd(cmd_name, args=None):
                        req = {"execute": cmd_name}
                        if args is not None:
                            req["arguments"] = args
                        qmp_f.write((json.dumps(req) + "\n").encode())
                        while True:
                            msg = json.loads(qmp_f.readline().decode())
                            if "event" not in msg:
                                return msg

                    qmp_f.readline()  # greeting
                    self.assertIn("return", qmp_cmd("qmp_capabilities"))

                    if attach_before_cont:
                        # Simulate a slow 250ms USB helper capture handshake while
                        # QEMU stays paused in RUN_STATE_PRELAUNCH (-S).
                        time.sleep(0.25)

                        def recv_exact(sock, n):
                            buf = bytearray()
                            while len(buf) < n:
                                chunk = sock.recv(n - len(buf))
                                if not chunk:
                                    raise EOFError("unexpected EOF from QEMU usbredir")
                                buf.extend(chunk)
                            return bytes(buf)

                        def pkt32(ptype, body, pid=0):
                            return struct.pack("<III", ptype, len(body), pid) + body

                        def pkt64(ptype, body, pid=0):
                            return struct.pack("<IIQ", ptype, len(body), pid) + body

                        # Real usbredirhost requires bidirectional hello negotiation
                        # before sending device_connect. Send hello first, then MUST
                        # receive QEMU's 80-byte hello while still in RUN_STATE_PRELAUNCH.
                        caps = 0xFF
                        hello = b"test-usbredir".ljust(64, b"\x00") + struct.pack("<I", caps)
                        conn.sendall(pkt32(0, hello))
                        q_hdr = recv_exact(conn, 12)
                        q_type, q_len, _ = struct.unpack("<III", q_hdr)
                        self.assertEqual(q_type, 0, "QEMU must send usb_redir_hello during prelaunch")
                        self.assertGreaterEqual(q_len, 68)
                        q_hello = recv_exact(conn, q_len)
                        self.assertTrue(q_hello[:64].rstrip(b"\x00"), "QEMU hello version missing")

                        # Now advertise a real USB 2.0 Mass Storage (BOT) interface + endpoints.
                        if_num = [0] * 32
                        if_cls = [0x08] + [0] * 31
                        if_sub = [0x06] + [0] * 31
                        if_pro = [0x50] + [0] * 31
                        iface = struct.pack("<I32B32B32B32B", 1, *if_num, *if_cls, *if_sub, *if_pro)
                        # usbredir endpoint index: 0..15 = OUT 0..15, 16..31 = IN 0..15.
                        ep_type = [0xFF] * 32
                        ep_int = [0] * 32
                        ep_if = [0] * 32
                        ep_mps = [0] * 32
                        ep_streams = [0] * 32
                        ep_type[0] = 0; ep_mps[0] = 64       # EP0 OUT control
                        ep_type[16] = 0; ep_mps[16] = 64     # EP0 IN control
                        ep_type[2] = 2; ep_mps[2] = 512      # EP2 OUT bulk (0x02)
                        ep_type[17] = 2; ep_mps[17] = 512    # EP1 IN bulk (0x81)
                        ep = struct.pack("<32B32B32B32H32I", *ep_type, *ep_int, *ep_if, *ep_mps, *ep_streams)
                        dev_conn = struct.pack("<BBBBHHH", 2, 0, 0, 0, 0x0781, 0x5583, 0x0100)
                        conn.sendall(pkt64(4, iface) + pkt64(5, ep) + pkt64(1, dev_conn))

                        # Attachment MUST complete while still paused in prelaunch
                        # BEFORE sending QMP cont (no race against SeaBIOS/OVMF).
                        status_before = qmp_cmd("query-status").get("return", {})
                        self.assertFalse(status_before.get("running"))
                        self.assertEqual(status_before.get("status"), "prelaunch")
                        attached = False
                        for _ in range(30):
                            res = qmp_cmd("qom-get", {"path": "/machine/peripheral/usb0", "property": "attached"})
                            if res.get("return") is True:
                                attached = True
                                break
                            time.sleep(0.05)
                        self.assertTrue(attached, "usb-redir device must finish attaching during prelaunch BEFORE cont")

                        # Synthetic USB Mass Storage (BOT) responder so SeaBIOS performs
                        # full enumeration (INQUIRY, READ CAPACITY, READ(10)) instead of stalling.
                        dev_desc = struct.pack(
                            "<BBHBBBBHHHBBBB",
                            18, 1, 0x0200, 0, 0, 0, 64, 0x0781, 0x5583, 0x0100, 1, 2, 3, 1,
                        )
                        cfg_desc = (
                            struct.pack("<BBHBBBBB", 9, 2, 32, 1, 1, 0, 0x80, 50)
                            + struct.pack("<BBBBBBBBB", 9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0)
                            + struct.pack("<BBBBHB", 7, 5, 0x81, 0x02, 512, 0)
                            + struct.pack("<BBBBHB", 7, 5, 0x02, 0x02, 512, 0)
                        )
                        def utf16_str_desc(text):
                            enc = text.encode("utf-16le")
                            return struct.pack("<BB", 2 + len(enc), 3) + enc
                        str_descs = {
                            0: struct.pack("<BBH", 4, 3, 0x0409),
                            1: utf16_str_desc("VAGTEST"),
                            2: utf16_str_desc("BOOT USB DISK"),
                            3: utf16_str_desc("000012345678"),
                        }
                        sector0 = bytearray(512)
                        # Minimal 16-bit x86 MBR (loaded at 0x7C00): writes
                        # "VAG_USB_BOOT_OK\n" to isa-debugcon (0x402) then halts.
                        mbr_code = bytes([
                            0xFA,                   # cli
                            0x31, 0xC0,             # xor ax, ax
                            0x8E, 0xD8,             # mov ds, ax
                            0xBE, 0x17, 0x7C,       # mov si, 0x7C17
                            0xBA, 0x02, 0x04,       # mov dx, 0x0402
                            0xFC,                   # cld
                            0xAC,                   # lodsb
                            0x84, 0xC0,             # test al, al
                            0x74, 0x03,             # jz +3 (hlt)
                            0xEE,                   # out dx, al
                            0xEB, 0xF8,             # jmp -8 (lodsb)
                            0xF4,                   # hlt
                            0xEB, 0xFD,             # jmp -3 (hlt)
                        ]) + b"VAG_USB_BOOT_OK\n\x00"
                        sector0[:len(mbr_code)] = mbr_code
                        sector0[510] = 0x55
                        sector0[511] = 0xAA
                        msc_state = {
                            "scsi_reads": 0,
                            "read_in_flight": False,
                            "read_data_bytes_sent": 0,
                            "read_csw_sent": 0,
                            "pending_in": b"",
                            "pending_csw": b"",
                        }

                        def msc_loop():
                            conn.settimeout(0.2)
                            while not stop_msc.is_set():
                                try:
                                    hdr = recv_exact(conn, 16)
                                except socket.timeout:
                                    continue
                                except (EOFError, OSError):
                                    break
                                ptype, plen, pid = struct.unpack("<IIQ", hdr)
                                body = recv_exact(conn, plen) if plen else b""
                                if ptype == 6:  # usb_redir_set_configuration
                                    cfg = body[0] if body else 1
                                    conn.sendall(pkt64(8, struct.pack("<BB", 0, cfg), pid))
                                elif ptype == 100:  # usb_redir_control_packet
                                    ep_addr, req, reqtype, _st, val, idx, length = struct.unpack("<BBBBHHH", body[:10])
                                    resp_data = b""
                                    st = 0
                                    if reqtype == 0x80 and req == 0x06:  # GET_DESCRIPTOR
                                        dtype = (val >> 8) & 0xFF
                                        didx = val & 0xFF
                                        if dtype == 1:
                                            resp_data = dev_desc[:length]
                                        elif dtype == 2:
                                            resp_data = cfg_desc[:length]
                                        elif dtype == 3 and didx in str_descs:
                                            resp_data = str_descs[didx][:length]
                                        else:
                                            st = 3  # stall
                                    elif reqtype == 0xA1 and req == 0xFE:  # GET_MAX_LUN
                                        resp_data = b"\x00"[:length]
                                    elif reqtype == 0x21 and req == 0xFF:  # BOT reset
                                        msc_state["read_in_flight"] = False
                                        msc_state["pending_in"] = b""
                                        msc_state["pending_csw"] = b""
                                    reply_hdr = struct.pack("<BBBBHHH", ep_addr, req, reqtype, st, val, idx, len(resp_data))
                                    conn.sendall(pkt64(100, reply_hdr + resp_data, pid))
                                elif ptype == 101:  # usb_redir_bulk_packet (32-bit length: ep, status, length_lo, stream_id, length_hi)
                                    ep_addr, _st, len_lo, stream_id, len_hi = struct.unpack("<BBHIH", body[:10])
                                    data = body[10:]
                                    if ep_addr == 0x02:  # Bulk OUT (CBW)
                                        if len(data) >= 31 and data[:4] == b"USBC":
                                            tag = struct.unpack("<I", data[4:8])[0]
                                            cdb = data[15:31]
                                            opcode = cdb[0]
                                            msc_state["read_in_flight"] = False
                                            if opcode == 0x12:  # INQUIRY
                                                inq = bytearray(36)
                                                inq[0] = 0x00  # direct-access block device
                                                inq[1] = 0x80  # removable
                                                inq[2] = 0x04  # SPC-2
                                                inq[3] = 0x02
                                                inq[4] = 31
                                                inq[8:16] = b"VAGTEST "
                                                inq[16:32] = b"BOOT USB DISK   "
                                                inq[32:36] = b"1.00"
                                                msc_state["pending_in"] = bytes(inq)
                                            elif opcode == 0x25:  # READ CAPACITY(10)
                                                msc_state["pending_in"] = struct.pack(">II", 0x7FFF, 512)
                                            elif opcode == 0x1A:  # MODE SENSE(6)
                                                msc_state["pending_in"] = b"\x03\x00\x00\x00"
                                            elif opcode == 0x28:  # READ(10)
                                                blocks = struct.unpack(">H", cdb[7:9])[0] or 1
                                                msc_state["scsi_reads"] += 1
                                                msc_state["read_in_flight"] = True
                                                msc_state["pending_in"] = bytes(sector0) * blocks
                                            else:  # TEST UNIT READY etc.
                                                msc_state["pending_in"] = b""
                                            msc_state["pending_csw"] = struct.pack("<4sIIB", b"USBS", tag, 0, 0)
                                        reply_hdr = struct.pack("<BBHIH", ep_addr, 0, len(data) & 0xFFFF, stream_id, (len(data) >> 16) & 0xFFFF)
                                        conn.sendall(pkt64(101, reply_hdr, pid))
                                    elif ep_addr == 0x81:  # Bulk IN (Data or CSW)
                                        req_len = len_lo | (len_hi << 16)
                                        sending_data = bool(msc_state["pending_in"])
                                        if sending_data:
                                            chunk = msc_state["pending_in"][:req_len]
                                            msc_state["pending_in"] = msc_state["pending_in"][len(chunk):]
                                        else:
                                            chunk = msc_state["pending_csw"][:req_len]
                                            msc_state["pending_csw"] = b""
                                        reply_hdr = struct.pack("<BBHIH", ep_addr, 0, len(chunk) & 0xFFFF, stream_id, (len(chunk) >> 16) & 0xFFFF)
                                        conn.sendall(pkt64(101, reply_hdr + chunk, pid))
                                        if msc_state["read_in_flight"]:
                                            if sending_data:
                                                msc_state["read_data_bytes_sent"] += len(chunk)
                                            elif len(chunk) == 13 and chunk[:4] == b"USBS" and chunk[12] == 0:
                                                msc_state["read_csw_sent"] += 1
                                                msc_state["read_in_flight"] = False

                        msc_thread = threading.Thread(target=msc_loop, daemon=True)
                        msc_thread.start()

                        # Now let SeaBIOS boot and verify genuine USB MSC enumeration,
                        # completed READ(10) data + CSW transfer, and MBR execution.
                        self.assertIn("return", qmp_cmd("cont"))
                        seabios_log = ""
                        bios_deadline = time.monotonic() + 8
                        while time.monotonic() < bios_deadline:
                            if debug_path.exists():
                                seabios_log = debug_path.read_text(errors="ignore")
                                if (
                                    "USB MSC blksize=512" in seabios_log
                                    and "VAG_USB_BOOT_OK" in seabios_log
                                    and msc_state["read_data_bytes_sent"] >= 512
                                    and msc_state["read_csw_sent"] >= 1
                                ):
                                    break
                            time.sleep(0.05)
                        self.assertIn("USB MSC vendor='VAGTEST' product='BOOT USB DISK'", seabios_log, f"SeaBIOS did not enumerate boot USB MSC:\n{seabios_log}")
                        self.assertIn("USB MSC blksize=512 sectors=0x8000", seabios_log, f"SeaBIOS missing MSC capacity:\n{seabios_log}")
                        self.assertGreaterEqual(msc_state["read_data_bytes_sent"], 512, f"SeaBIOS did not complete sector data transfer:\n{seabios_log}")
                        self.assertGreaterEqual(msc_state["read_csw_sent"], 1, f"SeaBIOS did not complete READ(10) CSW:\n{seabios_log}")
                        self.assertIn("VAG_USB_BOOT_OK", seabios_log, f"SeaBIOS did not execute boot sector from USB MSC:\n{seabios_log}")

                        stop_msc.set()
                        msc_thread.join(timeout=2)

                        self.assertIn("return", qmp_cmd("device_del", {"id": "usb0"}))
                        rm = qmp_cmd("chardev-remove", {"id": "chr0"})
                        self.assertTrue(
                            "return" in rm or "not found" in rm.get("error", {}).get("desc", "").lower(),
                            f"unexpected chardev-remove result: {rm}",
                        )
                        chardevs = qmp_cmd("query-chardev").get("return", [])
                        self.assertFalse(any(c.get("label") == "chr0" for c in chardevs))
                    else:
                        # Rollback path while still paused at -S (before cont).
                        self.assertIn("return", qmp_cmd("device_del", {"id": "usb0"}))
                        rm = qmp_cmd("chardev-remove", {"id": "chr0"})
                        self.assertTrue(
                            "return" in rm or "not found" in rm.get("error", {}).get("desc", "").lower(),
                            f"unexpected paused chardev-remove result: {rm}",
                        )
                        chardevs = qmp_cmd("query-chardev").get("return", [])
                        self.assertFalse(any(c.get("label") == "chr0" for c in chardevs))
                        self.assertIn("return", qmp_cmd("cont"))
                        status = qmp_cmd("query-status")
                        self.assertTrue(status.get("return", {}).get("running"))

                    qmp_cmd("quit")
                finally:
                    stop_msc.set()
                    if msc_thread:
                        msc_thread.join(timeout=2)
                    if qmp_f:
                        qmp_f.close()
                    if qmp:
                        qmp.close()
                    if conn:
                        conn.close()
                    srv.close()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

        def run_qemu_prelaunch_reconnect_case():
            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                qmp_path = Path(directory) / "qmp.sock"
                usb_path = Path(directory) / "usb.sock"
                cmd = [
                    str(qemu), "-nodefaults", "-display", "none", "-S",
                    "-machine", "q35", "-accel", "tcg", "-m", "128",
                    "-device", "qemu-xhci,id=xhci,p2=8,p3=8",
                    "-chardev", f"socket,id=chr0,path={usb_path},server=on,wait=off",
                    "-device", "usb-redir,id=usb0,chardev=chr0,bus=xhci.0,port=8,bulk-only=true",
                    "-qmp", f"unix:{qmp_path},server=on,wait=off",
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                qmp = None
                qmp_f = None
                c1 = None
                c2 = None
                try:
                    deadline = time.monotonic() + 10
                    while (not qmp_path.exists() or not usb_path.exists()) and time.monotonic() < deadline:
                        time.sleep(0.02)
                    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    qmp.settimeout(5)
                    qmp.connect(str(qmp_path))
                    qmp_f = qmp.makefile("rwb", buffering=0)

                    def qmp_cmd(cmd_name, args=None):
                        req = {"execute": cmd_name}
                        if args is not None:
                            req["arguments"] = args
                        qmp_f.write((json.dumps(req) + "\n").encode())
                        while True:
                            msg = json.loads(qmp_f.readline().decode())
                            if "event" not in msg:
                                return msg

                    def recv_exact(sock, n):
                        buf = bytearray()
                        while len(buf) < n:
                            chunk = sock.recv(n - len(buf))
                            if not chunk:
                                raise EOFError("unexpected EOF from QEMU usbredir")
                            buf.extend(chunk)
                        return bytes(buf)

                    def handshake_and_connect(sock):
                        hello = b"test-usbredir".ljust(64, b"\x00") + struct.pack("<I", 0xFF)
                        sock.sendall(struct.pack("<III", 0, len(hello), 0) + hello)
                        q_type, q_len, _ = struct.unpack("<III", recv_exact(sock, 12))
                        self.assertEqual(q_type, 0)
                        recv_exact(sock, q_len)
                        if_num = [0] * 32
                        if_cls = [0x08] + [0] * 31
                        if_sub = [0x06] + [0] * 31
                        if_pro = [0x50] + [0] * 31
                        iface = struct.pack("<I32B32B32B32B", 1, *if_num, *if_cls, *if_sub, *if_pro)
                        ep_type = [0xFF] * 32
                        ep_int = [0] * 32
                        ep_if = [0] * 32
                        ep_mps = [0] * 32
                        ep_streams = [0] * 32
                        ep_type[0] = 0; ep_mps[0] = 64
                        ep_type[16] = 0; ep_mps[16] = 64
                        ep = struct.pack("<32B32B32B32H32I", *ep_type, *ep_int, *ep_if, *ep_mps, *ep_streams)
                        dev_conn = struct.pack("<BBBBHHH", 2, 0, 0, 0, 0x0781, 0x5583, 0x0100)
                        sock.sendall(
                            struct.pack("<IIQ", 4, len(iface), 0) + iface
                            + struct.pack("<IIQ", 5, len(ep), 0) + ep
                            + struct.pack("<IIQ", 1, len(dev_conn), 0) + dev_conn
                        )

                    qmp_f.readline()  # greeting
                    self.assertIn("return", qmp_cmd("qmp_capabilities"))

                    # First prelaunch connection reaches attached=True.
                    c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    c1.settimeout(3)
                    c1.connect(str(usb_path))
                    handshake_and_connect(c1)
                    attached = False
                    for _ in range(30):
                        if qmp_cmd("qom-get", {"path": "/machine/peripheral/usb0", "property": "attached"}).get("return") is True:
                            attached = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(attached)

                    # Disconnect while still in prelaunch and wait for detach.
                    c1.close()
                    c1 = None
                    detached = False
                    for _ in range(30):
                        if qmp_cmd("qom-get", {"path": "/machine/peripheral/usb0", "property": "attached"}).get("return") is False:
                            detached = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(detached)

                    # Reconnect on the SAME prelaunch endpoint: must reattach
                    # immediately without stalling on paused QEMU_CLOCK_VIRTUAL.
                    c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    c2.settimeout(3)
                    c2.connect(str(usb_path))
                    handshake_and_connect(c2)
                    t0 = time.monotonic()
                    reattached = False
                    while time.monotonic() - t0 < 2.0:
                        if qmp_cmd("qom-get", {"path": "/machine/peripheral/usb0", "property": "attached"}).get("return") is True:
                            reattached = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(reattached, "reconnect on same prelaunch usb-redir endpoint stalled on virtual timer")
                    st = qmp_cmd("query-status").get("return", {})
                    self.assertFalse(st.get("running"))
                    self.assertEqual(st.get("status"), "prelaunch")
                    qmp_cmd("quit")
                finally:
                    for sock in (c1, c2, qmp_f, qmp):
                        if sock:
                            sock.close()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

        run_qemu_case(attach_before_cont=True)
        run_qemu_case(attach_before_cont=False)
        run_qemu_prelaunch_reconnect_case()


if __name__ == "__main__":
    unittest.main()
