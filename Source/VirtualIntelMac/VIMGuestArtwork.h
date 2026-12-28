#pragma once
#import <AppKit/AppKit.h>
#import "VIMGuestFamilies.h"
#import "VIMMachine.h"

/// Returns YES for any recognized Windows guest identifier, including
/// reserved future versions whose icons are bundled in Assets.xcassets.
NS_INLINE BOOL VIMIsAnyWindowsGuestIdentifier(NSString *guest) {
    return VIMIsWindowsGuest(guest) ||
        [@[@"winxp", @"win8", @"win81", @"win10", @"win11"] containsObject:guest ?: @""];
}

/// Returns the bundled OS icon image for a guest identifier.
NS_INLINE NSImage *VIMGuestIconImage(NSString *guest) {
    NSString *key = ([@[@"win8", @"win81"] containsObject:guest ?: @""]) ? @"win10" : (guest ?: @"");
    return key.length ? [NSImage imageNamed:[key stringByAppendingString:@"Icon"]] : nil;
}

/// Returns the per-VM live thumbnail URL inside the package's State directory.
NS_INLINE NSURL *VIMMachineThumbnailURL(NSURL *machineURL) {
    return machineURL ? [machineURL URLByAppendingPathComponent:@"State/Thumbnail.jpg"] : nil;
}

/// Generates and caches a 16:10 era-matched gradient cover card with a
/// centered dashboard-icons Windows mark for Windows VMs lacking a capture.
NS_INLINE NSImage *VIMWindowsDefaultCoverImage(NSString *guest) {
    NSString *key = VIMIsAnyWindowsGuestIdentifier(guest) ? guest : @"win7";
    static NSCache<NSString *, NSImage *> *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [NSCache new]; });
    NSImage *cached = [cache objectForKey:key];
    if (cached) return cached;

    NSDictionary<NSString *, NSArray<NSArray<NSNumber *> *> *> *palettes = @{
        @"winxp": @[
            @[@0.09, @0.35, @0.78],
            @[@0.18, @0.52, @0.91],
            @[@0.39, @0.71, @0.97],
        ],
        @"vista": @[
            @[@0.03, @0.15, @0.21],
            @[@0.05, @0.31, @0.39],
            @[@0.09, @0.48, @0.49],
        ],
        @"win7": @[
            @[@0.04, @0.23, @0.47],
            @[@0.08, @0.40, @0.72],
            @[@0.22, @0.64, @0.91],
        ],
        @"win8": @[
            @[@0.04, @0.15, @0.35],
            @[@0.06, @0.30, @0.59],
            @[@0.11, @0.47, @0.83],
        ],
        @"win81": @[
            @[@0.04, @0.15, @0.35],
            @[@0.06, @0.30, @0.59],
            @[@0.11, @0.47, @0.83],
        ],
        @"win10": @[
            @[@0.04, @0.15, @0.35],
            @[@0.06, @0.30, @0.59],
            @[@0.11, @0.47, @0.83],
        ],
        @"win11": @[
            @[@0.05, @0.11, @0.30],
            @[@0.11, @0.26, @0.62],
            @[@0.29, @0.55, @1.00],
        ],
    };
    NSArray<NSArray<NSNumber *> *> *stops = palettes[key] ?: palettes[@"win7"];
    NSColor *(^colorAt)(NSUInteger) = ^NSColor *(NSUInteger i) {
        NSArray<NSNumber *> *c = stops[i];
        return [NSColor colorWithSRGBRed:c[0].doubleValue green:c[1].doubleValue blue:c[2].doubleValue alpha:1.0];
    };

    NSSize canvasSize = NSMakeSize(640, 400);
    NSImage *image = [NSImage imageWithSize:canvasSize flipped:NO drawingHandler:^BOOL(NSRect dst) {
        NSGradient *bg = [[NSGradient alloc] initWithColors:@[colorAt(0), colorAt(1), colorAt(2)]];
        [bg drawInRect:dst angle:35.0];

        // Subtle Aero glass diagonal highlight sheen.
        [NSGraphicsContext saveGraphicsState];
        NSBezierPath *sheen = [NSBezierPath bezierPath];
        [sheen moveToPoint:NSMakePoint(0, NSHeight(dst))];
        [sheen lineToPoint:NSMakePoint(NSWidth(dst) * 0.72, NSHeight(dst))];
        [sheen curveToPoint:NSMakePoint(0, NSHeight(dst) * 0.25)
              controlPoint1:NSMakePoint(NSWidth(dst) * 0.45, NSHeight(dst) * 0.68)
              controlPoint2:NSMakePoint(NSWidth(dst) * 0.18, NSHeight(dst) * 0.48)];
        [sheen closePath];
        NSGradient *highlight = [[NSGradient alloc]
            initWithStartingColor:[NSColor.whiteColor colorWithAlphaComponent:0.16]
                      endingColor:[NSColor.whiteColor colorWithAlphaComponent:0.0]];
        [highlight drawInBezierPath:sheen angle:-45.0];
        [NSGraphicsContext restoreGraphicsState];

        NSImage *icon = VIMGuestIconImage(key) ?: VIMGuestIconImage(@"win7");
        if (icon && icon.size.width > 0 && icon.size.height > 0) {
            CGFloat maxSide = 152.0;
            CGFloat scale = MIN(maxSide / icon.size.width, maxSide / icon.size.height);
            NSSize iconSize = NSMakeSize(round(icon.size.width * scale), round(icon.size.height * scale));
            NSRect iconRect = NSMakeRect(round((NSWidth(dst) - iconSize.width) / 2.0),
                                         round((NSHeight(dst) - iconSize.height) / 2.0),
                                         iconSize.width, iconSize.height);
            [NSGraphicsContext saveGraphicsState];
            NSShadow *shadow = [NSShadow new];
            shadow.shadowBlurRadius = 16.0;
            shadow.shadowOffset = NSMakeSize(0, -4.0);
            shadow.shadowColor = [NSColor.blackColor colorWithAlphaComponent:0.28];
            [shadow set];
            [icon drawInRect:iconRect
                    fromRect:NSZeroRect
                   operation:NSCompositingOperationSourceOver
                    fraction:1.0
              respectFlipped:YES
                       hints:@{NSImageHintInterpolation: @(NSImageInterpolationHigh)}];
            [NSGraphicsContext restoreGraphicsState];
        }
        return YES;
    }];
    if (image) [cache setObject:image forKey:key];
    return image;
}

/// Returns the default wallpaper/cover image for a guest OS.
NS_INLINE NSImage *VIMGuestWallpaperImage(NSString *guest) {
    NSImage *named = guest.length ? [NSImage imageNamed:[guest stringByAppendingString:@"Wallpaper"]] : nil;
    if (named) return named;
    if (VIMIsAnyWindowsGuestIdentifier(guest)) return VIMWindowsDefaultCoverImage(guest);
    return [NSImage imageNamed:@"tigerWallpaper"];
}

/// Returns the best thumbnail for a VM: its latest live capture if present,
/// otherwise the guest OS default cover/wallpaper.
NS_INLINE NSImage *VIMLibraryThumbnailForMachine(VIMMachine *machine) {
    NSURL *thumbURL = VIMMachineThumbnailURL(machine.URL);
    if (thumbURL) {
        NSDate *mtime = nil;
        if ([thumbURL getResourceValue:&mtime forKey:NSURLContentModificationDateKey error:nil]) {
            static NSCache<NSString *, NSDictionary *> *thumbCache;
            static dispatch_once_t once;
            dispatch_once(&once, ^{ thumbCache = [NSCache new]; });
            NSDictionary *entry = [thumbCache objectForKey:thumbURL.path];
            NSDate *cachedDate = entry[@"mtime"];
            NSImage *cachedImage = entry[@"image"];
            if (cachedImage && (!mtime || [cachedDate isEqualToDate:mtime])) {
                return cachedImage;
            }
            NSImage *loaded = [[NSImage alloc] initWithContentsOfURL:thumbURL];
            if (loaded && loaded.size.width > 0 && loaded.size.height > 0) {
                [thumbCache setObject:@{@"mtime": mtime ?: NSDate.distantPast, @"image": loaded}
                               forKey:thumbURL.path];
                return loaded;
            }
        }
    }
    return VIMGuestWallpaperImage(machine.guest);
}
