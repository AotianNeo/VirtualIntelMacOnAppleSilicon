#pragma once
#import "VIMGuestFamilies.h"
#import <Foundation/Foundation.h>

// Retain the existing primary optical/disk slot. Additional ISO/DMG images
// use independent USB Bulk-Only devices, created only when used. Three extra
// drives fit on either existing controller without a slow USB1 hub or a new
// controller. El Capitan introduced the native USBHost xHCI driver, and Windows
// 8+ ships inbox usbxhci.sys (single qemu-xhci,p2=8,p3=8 where HID takes ports
// 1-3, AdditionalMedia slots 1-3 take ports 4-6, port 7 holds a slot-0 DMG,
// and port 8 is available to the precision touchpad). Keep older macOS and
// Windows XP/Vista/7 on EHCI usb.0.
static const NSUInteger VIMImageSlotCount=4;
static inline BOOL VIMImageUsesUSB3ForConfiguration(NSString *guest,NSDictionary *configuration) {
    if(VIMIsWindowsGuest(guest)) {
        return VIMWindowsUsesUSB3ForConfiguration(guest,configuration);
    }
    return [@[@"elcapitan",@"sierra",@"highsierra"] containsObject:guest?:@""]||VIMIsModernGuest(guest);
}
static inline BOOL VIMImageUsesUSB3(NSString *guest) {
    return VIMImageUsesUSB3ForConfiguration(guest,nil);
}
static inline NSString *VIMImageUSBBusForConfiguration(NSString *guest,NSDictionary *configuration) {
    return VIMImageUsesUSB3ForConfiguration(guest,configuration)?@"xhci.0":@"usb.0";
}
static inline NSString *VIMImageUSBBus(NSString *guest) {
    return VIMImageUSBBusForConfiguration(guest,nil);
}
static inline NSUInteger VIMImageUSBPortForConfiguration(NSString *guest,NSDictionary *configuration,NSUInteger slot) {
    BOOL usb3=VIMImageUsesUSB3ForConfiguration(guest,configuration);
    if(VIMIsWindowsGuest(guest)&&usb3) {
        // Ports 1-3 on Windows xhci.0 are reserved for usb-kbd, usb-tablet,
        // and usb-mouse. Map AdditionalMedia slots 1-3 to ports 4-6 (3+slot),
        // keeping ports 7-8 available for slot-0 DMG and the precision touchpad.
        return slot?3+slot:7;
    }
    return (usb3?1:3)+slot;
}
static inline NSUInteger VIMImageUSBPort(NSString *guest,NSUInteger slot) {
    return VIMImageUSBPortForConfiguration(guest,nil,slot);
}
static inline NSString *VIMImageSlotPath(NSDictionary *configuration,NSUInteger slot) {
    if(!slot)return configuration[@"OpticalMedia"]?:@"";
    NSArray *more=configuration[@"AdditionalMedia"];
    return slot<=more.count?more[slot-1]:@"";
}
static inline NSDictionary *VIMImageSlotSettings(NSDictionary *configuration,NSUInteger slot,NSString *path) {
    if(!slot)return @{@"OpticalMedia":path};
    NSMutableArray *more=[configuration[@"AdditionalMedia"] mutableCopy]?:[NSMutableArray new];
    while(more.count<slot)[more addObject:@""];
    more[slot-1]=path;
    while(more.count&&![more.lastObject length])[more removeLastObject];
    return @{@"AdditionalMedia":more};
}
// Forget only the selections actually skipped/ejected. A newer queued choice
// (possibly from another configuration window) must not be overwritten.
static inline NSDictionary *VIMImageClearedSelections(NSDictionary *configuration,NSDictionary<NSNumber *,NSString *> *removed) {
    NSMutableDictionary *current=[configuration mutableCopy],*changes=[NSMutableDictionary new];
    for(NSNumber *index in removed) {
        NSUInteger slot=index.unsignedIntegerValue;
        if(slot>=VIMImageSlotCount||![VIMImageSlotPath(current,slot) isEqual:removed[index]])continue;
        NSDictionary *setting=VIMImageSlotSettings(current,slot,@"");
        [current addEntriesFromDictionary:setting];[changes addEntriesFromDictionary:setting];
    }
    return changes;
}
static inline NSString *VIMImageSlotDevice(NSUInteger slot,NSString *format) {
    BOOL disk=[format isEqual:@"dmg"];
    if(!slot)return disk?@"image-device":@"cdrom-device";
    return [NSString stringWithFormat:@"image-disk-%lu",(unsigned long)slot];
}
