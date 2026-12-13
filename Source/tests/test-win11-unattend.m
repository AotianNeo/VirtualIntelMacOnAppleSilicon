#import <Foundation/Foundation.h>
#import "VIMGuestFamilies.h"
#import "VIMWin11Unattend.h"

static void check(BOOL cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
    printf("PASS: %s\n", msg);
}

int main(void) {
    @autoreleasepool {
        // 1. Default NIC policy (win2022 uses inbox e1000e unless explicitly overridden)
        check([VIMNetworkDeviceModel(@"win2022", @{}) isEqual:@"e1000e"],
              "win2022 default NIC is inbox e1000e");
        check([VIMNetworkDeviceModel(@"win2022", @{@"NetworkAdapter": @"virtio-net-pci"}) isEqual:@"virtio-net-pci"],
              "win2022 explicit virtio-net-pci override preserved");
        check([VIMNetworkDeviceModel(@"win11", @{}) isEqual:@"e1000e"],
              "win11 default NIC is e1000e");
        check([VIMNetworkDeviceModel(@"win10", @{}) isEqual:@"e1000e"],
              "win10 default NIC is e1000e");
        check([VIMNetworkDeviceModel(@"win8", @{}) isEqual:@"e1000e"],
              "win8 default NIC is e1000e");
        check(VIMIsUEFIWindowsGuest(@"win8"),
              "win8 defaults to UEFI");
        check([VIMEmulatedCPUModel(@"win8", YES) containsString:@"+3dnowprefetch"],
              "win8 CPU model includes +3dnowprefetch for Windows 8.1 x64");
        check([VIMNetworkDeviceModel(@"win7", @{}) isEqual:@"e1000"],
              "win7 default NIC is e1000");
        check([VIMNetworkDeviceModel(@"vista", @{}) isEqual:@"e1000"],
              "vista default NIC is e1000");
        check([VIMNetworkDeviceModel(@"winxp", @{}) isEqual:@"rtl8139"],
              "winxp default NIC is rtl8139");

        // 2. Autounattend.xml content invariants
        NSString *xml = VIMWin11AutounattendXMLString();
        check([xml containsString:@"xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\""],
              "Autounattend.xml declares wcm namespace");
        check([xml containsString:@"BypassTPMCheck"], "Autounattend.xml sets BypassTPMCheck");
        check([xml containsString:@"BypassSecureBootCheck"], "Autounattend.xml sets BypassSecureBootCheck");
        check([xml containsString:@"BypassRAMCheck"], "Autounattend.xml sets BypassRAMCheck");
        check([xml containsString:@"BypassNRO"], "Autounattend.xml sets BypassNRO");
        check([xml containsString:@"AllowUpgradesWithUnsupportedTPMOrCPU"],
              "Autounattend.xml sets AllowUpgradesWithUnsupportedTPMOrCPU");
        check([xml containsString:@"<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"],
              "Autounattend.xml enables interactive local account OOBE");
        check(![xml containsString:@"<LocalAccounts>"],
              "Autounattend.xml does not hardcode pre-created local user accounts");

        // 3. Single-file ISO 9660 Level 2 + Joliet builder & El Torito gate
        NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"vim-win11-unattend-%d", getpid()]];
        NSError *err = nil;
        check([NSFileManager.defaultManager createDirectoryAtPath:tmpDir
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:&err],
              "created temp directory");

        NSString *unattendISO = [tmpDir stringByAppendingPathComponent:@"win11-unattend.iso"];
        check(VIMWriteWin11UnattendISO(unattendISO, &err), "wrote win11-unattend.iso");
        NSData *isoData = [NSData dataWithContentsOfFile:unattendISO];
        check(isoData.length == 32u * 2048u, "helper ISO is 64 KiB (32 sectors)");
        check(!VIMISOContainsElToritoBootRecord(unattendISO),
              "helper ISO has no El Torito boot record");

        // Verify ISO 9660 PVD, Joliet SVD, Terminator, and embedded payload
        const uint8_t *b = (const uint8_t *)isoData.bytes;
        check(b[16 * 2048] == 0x01 && memcmp(b + 16 * 2048 + 1, "CD001", 5) == 0,
              "sector 16 is ISO 9660 PVD");
        check(b[17 * 2048] == 0x02 && memcmp(b + 17 * 2048 + 1, "CD001", 5) == 0 &&
              b[17 * 2048 + 88] == 0x25 && b[17 * 2048 + 89] == 0x2F && b[17 * 2048 + 90] == 0x45,
              "sector 17 is Joliet Level 3 SVD");
        check(b[18 * 2048] == 0xFF && memcmp(b + 18 * 2048 + 1, "CD001", 5) == 0,
              "sector 18 is Volume Descriptor Set Terminator");
        NSData *xmlBytes = [xml dataUsingEncoding:NSUTF8StringEncoding];
        check(memcmp(b + 25 * 2048, xmlBytes.bytes, xmlBytes.length) == 0,
              "sector 25 contains exact UTF-8 Autounattend.xml payload");

        // Synthesize a minimal bootable El Torito ISO for gate tests
        NSString *bootISO = [tmpDir stringByAppendingPathComponent:@"synthetic-bootable.iso"];
        NSMutableData *bootData = [NSMutableData dataWithLength:20u * 2048u];
        uint8_t *bb = (uint8_t *)bootData.mutableBytes;
        bb[16 * 2048] = 0x01; memcpy(bb + 16 * 2048 + 1, "CD001", 5); bb[16 * 2048 + 6] = 0x01;
        bb[17 * 2048] = 0x00; memcpy(bb + 17 * 2048 + 1, "CD001", 5); bb[17 * 2048 + 6] = 0x01;
        memcpy(bb + 17 * 2048 + 7, "EL TORITO SPECIFICATION", 23);
        bb[18 * 2048] = 0xFF; memcpy(bb + 18 * 2048 + 1, "CD001", 5); bb[18 * 2048 + 6] = 0x01;
        check([bootData writeToFile:bootISO atomically:YES], "wrote synthetic bootable ISO");

        check(VIMISOContainsElToritoBootRecord(bootISO), "El Torito detected on bootable ISO");
        check(VIMShouldAttachWin11UnattendISO(@"win11", @{}, bootISO, @{}),
              "win11 + bootable ISO enables helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win11", @{@"Win11AutoUnattend": @NO}, bootISO, @{}),
              "Win11AutoUnattend=NO disables helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win11", @{}, bootISO, @{@"VIM_WIN11_UNATTEND": @"0"}),
              "VIM_WIN11_UNATTEND=0 disables helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win11", @{}, unattendISO, @{}),
              "win11 + non-bootable ISO does not attach helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win10", @{}, bootISO, @{}),
              "win10 does not attach win11 helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win8", @{}, bootISO, @{}),
              "win8 does not attach win11 helper ISO");
        check(!VIMShouldAttachWin11UnattendISO(@"win2022", @{}, bootISO, @{}),
              "win2022 does not attach win11 helper ISO");

        [NSFileManager.defaultManager removeItemAtPath:tmpDir error:nil];
        printf("ALL PASS\n");
    }
    return 0;
}
