"""USB runtime checks. The native client talks to a scripted QMP peer, never a physical device."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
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


if __name__ == "__main__":
    unittest.main()
