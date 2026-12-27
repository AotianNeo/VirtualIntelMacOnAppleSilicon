/*
 * videoprt_min.h - Clean-room MIT Windows XP XDDM Video Miniport ABI definitions
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 * SPDX-License-Identifier: MIT
 *
 * Self-contained x86 (32-bit) ABI declarations for Windows XP SP3 videoprt.sys
 * and framebuf.dll so vagvbe.sys builds natively with modern MSVC / WDK 10+
 * toolchains without requiring legacy WDK 7600 or MinGW headers.
 */
#ifndef VAGVBE_VIDEOPRT_MIN_H
#define VAGVBE_VIDEOPRT_MIN_H

#ifdef _MSC_VER
#define VAG_STDCALL __stdcall
#define VAG_CDECL   __cdecl
#define VAG_IMPORT  __declspec(dllimport)
#else
#define VAG_STDCALL __attribute__((stdcall))
#define VAG_CDECL   __attribute__((cdecl))
#define VAG_IMPORT  __attribute__((dllimport))
#endif

typedef void                VOID, *PVOID;
typedef unsigned char       UCHAR, *PUCHAR, BOOLEAN, *PBOOLEAN;
typedef char                CHAR, *PCHAR;
typedef unsigned short      USHORT, *PUSHORT, WCHAR, *PWSTR;
typedef short               SHORT;
typedef unsigned long       ULONG, *PULONG, ULONG_PTR, *PULONG_PTR;
typedef long                LONG, *PLONG, VP_STATUS, *PVP_STATUS;
typedef unsigned long long  ULONGLONG;
typedef long long           LONGLONG;

#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef union _PHYSICAL_ADDRESS {
    struct {
        ULONG LowPart;
        LONG  HighPart;
    } u;
    LONGLONG QuadPart;
} PHYSICAL_ADDRESS, *PPHYSICAL_ADDRESS;

/* Win32 / VideoPort status codes */
#define NO_ERROR                    0L
#define ERROR_INVALID_FUNCTION      1L
#define ERROR_NOT_ENOUGH_MEMORY     8L
#define ERROR_DEV_NOT_EXIST         55L
#define ERROR_INVALID_PARAMETER     87L
#define ERROR_INSUFFICIENT_BUFFER   122L
#define ERROR_NO_MORE_DEVICES       259L

#define VIDEO_ENUM_NO_MORE_DEVICES  ERROR_NO_MORE_DEVICES

/* VideoPortDebugPrint levels */
typedef enum _VIDEO_DEBUG_LEVEL {
    Error = 0,
    Warn  = 1,
    Trace = 2,
    Info  = 3
} VIDEO_DEBUG_LEVEL;

/* Interface / Bus / DMA enums (x86 32-bit ints) */
typedef enum _INTERFACE_TYPE {
    InterfaceTypeUndefined = -1,
    Internal               = 0,
    Isa                    = 1,
    Eisa                   = 2,
    MicroChannel           = 3,
    TurboChannel           = 4,
    PCIBus                 = 5
} INTERFACE_TYPE;

typedef enum _KINTERRUPT_MODE {
    LevelSensitive = 0,
    Latched        = 1
} KINTERRUPT_MODE;

typedef enum _DMA_WIDTH {
    Width8Bits  = 0,
    Width16Bits = 1,
    Width32Bits = 2
} DMA_WIDTH;

typedef enum _DMA_SPEED {
    Compatible = 0,
    TypeA      = 1,
    TypeB      = 2,
    TypeC      = 3
} DMA_SPEED;

/* VideoPortGetDeviceBase / VideoPortMapMemory flags */
#define VIDEO_MEMORY_SPACE_MEMORY    0x00U
#define VIDEO_MEMORY_SPACE_IO        0x01U
#define VIDEO_MEMORY_SPACE_USER_MODE 0x02U
#define VIDEO_MEMORY_SPACE_DENSE     0x04U
#define VIDEO_MEMORY_SPACE_P6CACHE   0x08U

/* IOCTL helper & standard VIDEO IOCTLs */
#define FILE_DEVICE_VIDEO   0x00000023U
#define METHOD_BUFFERED     0U
#define FILE_ANY_ACCESS     0U
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((ULONG)(DeviceType) << 16) | ((ULONG)(Access) << 14) | ((ULONG)(Function) << 2) | (ULONG)(Method))

#define IOCTL_VIDEO_QUERY_AVAIL_MODES        CTL_CODE(FILE_DEVICE_VIDEO, 0x100, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_QUERY_NUM_AVAIL_MODES    CTL_CODE(FILE_DEVICE_VIDEO, 0x101, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_QUERY_CURRENT_MODE       CTL_CODE(FILE_DEVICE_VIDEO, 0x102, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_SET_CURRENT_MODE         CTL_CODE(FILE_DEVICE_VIDEO, 0x103, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_RESET_DEVICE             CTL_CODE(FILE_DEVICE_VIDEO, 0x104, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_SET_COLOR_REGISTERS      CTL_CODE(FILE_DEVICE_VIDEO, 0x107, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_MAP_VIDEO_MEMORY         CTL_CODE(FILE_DEVICE_VIDEO, 0x116, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_UNMAP_VIDEO_MEMORY       CTL_CODE(FILE_DEVICE_VIDEO, 0x117, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_VIDEO_QUERY_COLOR_CAPABILITIES CTL_CODE(FILE_DEVICE_VIDEO, 0x11A, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _VIDEO_ACCESS_RANGE {
    PHYSICAL_ADDRESS RangeStart;
    ULONG            RangeLength;
    UCHAR            RangeInIoSpace;
    UCHAR            RangeVisible;
    UCHAR            RangeShareable;
    UCHAR            RangePassive;
} VIDEO_ACCESS_RANGE, *PVIDEO_ACCESS_RANGE;

typedef struct _VIDEO_MEMORY {
    PVOID RequestedVirtualAddress;
} VIDEO_MEMORY, *PVIDEO_MEMORY;

typedef struct _VIDEO_MEMORY_INFORMATION {
    PVOID VideoRamBase;
    ULONG VideoRamLength;
    PVOID FrameBufferBase;
    ULONG FrameBufferLength;
} VIDEO_MEMORY_INFORMATION, *PVIDEO_MEMORY_INFORMATION;

#define VIDEO_MODE_MAP_MEM_LINEAR   0x40000000U
#define VIDEO_MODE_NO_ZERO_MEMORY   0x80000000U

typedef struct _VIDEO_MODE {
    ULONG RequestedMode;
} VIDEO_MODE, *PVIDEO_MODE;

#define VIDEO_MODE_COLOR            0x0001U
#define VIDEO_MODE_GRAPHICS         0x0002U
#define VIDEO_MODE_LINEAR           0x0100U

typedef struct _VIDEO_MODE_INFORMATION {
    ULONG Length;
    ULONG ModeIndex;
    ULONG VisScreenWidth;
    ULONG VisScreenHeight;
    ULONG ScreenStride;
    ULONG NumberOfPlanes;
    ULONG BitsPerPlane;
    ULONG Frequency;
    ULONG XMillimeter;
    ULONG YMillimeter;
    ULONG NumberRedBits;
    ULONG NumberGreenBits;
    ULONG NumberBlueBits;
    ULONG RedMask;
    ULONG GreenMask;
    ULONG BlueMask;
    ULONG AttributeFlags;
    ULONG VideoMemoryBitmapWidth;
    ULONG VideoMemoryBitmapHeight;
    ULONG DriverSpecificAttributeFlags;
} VIDEO_MODE_INFORMATION, *PVIDEO_MODE_INFORMATION;

typedef struct _VIDEO_NUM_MODES {
    ULONG NumModes;
    ULONG ModeInformationLength;
} VIDEO_NUM_MODES, *PVIDEO_NUM_MODES;

typedef enum _VIDEO_POWER_STATE {
    VideoPowerUnspecified = 0,
    VideoPowerOn          = 1,
    VideoPowerStandBy     = 2,
    VideoPowerSuspend     = 3,
    VideoPowerOff         = 4,
    VideoPowerHibernate   = 5,
    VideoPowerShutdown    = 6,
    VideoPowerMaximum     = 7
} VIDEO_POWER_STATE;

typedef struct _VIDEO_POWER_MANAGEMENT {
    ULONG Length;
    ULONG DPMSVersion;
    ULONG PowerState;
} VIDEO_POWER_MANAGEMENT, *PVIDEO_POWER_MANAGEMENT;

#define VIDEO_DEVICE_COLOR          0x00000001U

typedef struct _VIDEO_COLOR_CAPABILITIES {
    ULONG Length;
    ULONG AttributeFlags;
    LONG  RedPhosphoreDecay;
    LONG  GreenPhosphoreDecay;
    LONG  BluePhosphoreDecay;
    LONG  WhiteChromaticity_x;
    LONG  WhiteChromaticity_y;
    LONG  WhiteChromaticity_Y;
    LONG  RedChromaticity_x;
    LONG  RedChromaticity_y;
    LONG  GreenChromaticity_x;
    LONG  GreenChromaticity_y;
    LONG  BlueChromaticity_x;
    LONG  BlueChromaticity_y;
    LONG  WhiteGamma;
    LONG  RedGamma;
    LONG  GreenGamma;
    LONG  BlueGamma;
} VIDEO_COLOR_CAPABILITIES, *PVIDEO_COLOR_CAPABILITIES;

typedef struct _STATUS_BLOCK {
    union {
        VP_STATUS Status;
        PVOID     Pointer;
    } u;
    ULONG_PTR Information;
} STATUS_BLOCK, *PSTATUS_BLOCK;

typedef struct _VIDEO_REQUEST_PACKET {
    ULONG         IoControlCode;
    PSTATUS_BLOCK StatusBlock;
    PVOID         InputBuffer;
    ULONG         InputBufferLength;
    PVOID         OutputBuffer;
    ULONG         OutputBufferLength;
} VIDEO_REQUEST_PACKET, *PVIDEO_REQUEST_PACKET;

typedef struct _VIDEO_CHILD_ENUM_INFO {
    ULONG Size;
    ULONG ChildDescriptorSize;
    ULONG ChildIndex;
    ULONG ACPIHwId;
    PVOID ChildHwDeviceExtension;
} VIDEO_CHILD_ENUM_INFO, *PVIDEO_CHILD_ENUM_INFO;

typedef enum _VIDEO_CHILD_TYPE {
    Monitor         = 1,
    NonPrimaryChip  = 2,
    VideoChip       = 3,
    Other           = 4
} VIDEO_CHILD_TYPE, *PVIDEO_CHILD_TYPE;

typedef PVOID (VAG_STDCALL *PVIDEO_PORT_GET_PROC_ADDRESS)(
    PVOID HwDeviceExtension,
    PUCHAR FunctionName);

typedef struct _VIDEO_PORT_CONFIG_INFO {
    ULONG                        Length;
    ULONG                        SystemIoBusNumber;
    INTERFACE_TYPE               AdapterInterfaceType;
    ULONG                        BusInterruptLevel;
    ULONG                        BusInterruptVector;
    KINTERRUPT_MODE              InterruptMode;
    ULONG                        NumEmulatorAccessEntries;
    PVOID                        EmulatorAccessEntries;
    ULONG_PTR                    EmulatorAccessEntriesContext;
    PHYSICAL_ADDRESS             VdmPhysicalVideoMemoryAddress;
    ULONG                        VdmPhysicalVideoMemoryLength;
    ULONG                        HardwareStateSize;
    ULONG                        DmaChannel;
    ULONG                        DmaPort;
    UCHAR                        DmaShareable;
    UCHAR                        InterruptShareable;
    BOOLEAN                      Master;
    DMA_WIDTH                    DmaWidth;
    DMA_SPEED                    DmaSpeed;
    BOOLEAN                      bMapBuffers;
    BOOLEAN                      NeedPhysicalAddresses;
    BOOLEAN                      DemandMode;
    ULONG                        MaximumTransferLength;
    ULONG                        NumberOfPhysicalBreaks;
    BOOLEAN                      ScatterGather;
    ULONG                        MaximumScatterGatherChunkSize;
    PVIDEO_PORT_GET_PROC_ADDRESS VideoPortGetProcAddress;
    PWSTR                        DriverRegistryPath;
    ULONGLONG                    SystemMemorySize;
} VIDEO_PORT_CONFIG_INFO, *PVIDEO_PORT_CONFIG_INFO;

typedef VP_STATUS (VAG_STDCALL *PVIDEO_HW_FIND_ADAPTER)(
    PVOID HwDeviceExtension,
    PVOID HwContext,
    PWSTR ArgumentString,
    PVIDEO_PORT_CONFIG_INFO ConfigInfo,
    PUCHAR Again);

typedef BOOLEAN (VAG_STDCALL *PVIDEO_HW_INITIALIZE)(
    PVOID HwDeviceExtension);

typedef BOOLEAN (VAG_STDCALL *PVIDEO_HW_INTERRUPT)(
    PVOID HwDeviceExtension);

typedef BOOLEAN (VAG_STDCALL *PVIDEO_HW_START_IO)(
    PVOID HwDeviceExtension,
    PVIDEO_REQUEST_PACKET RequestPacket);

typedef BOOLEAN (VAG_STDCALL *PVIDEO_HW_RESET_HW)(
    PVOID HwDeviceExtension,
    ULONG Columns,
    ULONG Rows);

typedef VOID (VAG_STDCALL *PVIDEO_HW_TIMER)(
    PVOID HwDeviceExtension);

typedef ULONG (VAG_STDCALL *PVIDEO_HW_START_DMA)(
    PVOID HwDeviceExtension,
    PVOID pDma);

typedef VP_STATUS (VAG_STDCALL *PVIDEO_HW_POWER_SET)(
    PVOID HwDeviceExtension,
    ULONG HwId,
    PVIDEO_POWER_MANAGEMENT VideoPowerControl);

typedef VP_STATUS (VAG_STDCALL *PVIDEO_HW_POWER_GET)(
    PVOID HwDeviceExtension,
    ULONG HwId,
    PVIDEO_POWER_MANAGEMENT VideoPowerControl);

typedef VP_STATUS (VAG_STDCALL *PVIDEO_HW_GET_CHILD_DESCRIPTOR)(
    PVOID HwDeviceExtension,
    PVIDEO_CHILD_ENUM_INFO ChildEnumInfo,
    PVIDEO_CHILD_TYPE VideoChildType,
    PUCHAR pChildDescriptor,
    PULONG UId,
    PULONG pUnused);

typedef VP_STATUS (VAG_STDCALL *PVIDEO_HW_QUERY_INTERFACE)(
    PVOID HwDeviceExtension,
    PVOID QueryInterface);

typedef VOID (VAG_STDCALL *PVIDEO_HW_LEGACYRESOURCES)(
    ULONG VendorId,
    ULONG DeviceId,
    PVIDEO_ACCESS_RANGE *LegacyResourceList,
    PULONG LegacyResourceCount);

typedef struct _VIDEO_HW_INITIALIZATION_DATA {
    ULONG                          HwInitDataSize;
    INTERFACE_TYPE                 AdapterInterfaceType;
    PVIDEO_HW_FIND_ADAPTER         HwFindAdapter;
    PVIDEO_HW_INITIALIZE           HwInitialize;
    PVIDEO_HW_INTERRUPT            HwInterrupt;
    PVIDEO_HW_START_IO             HwStartIO;
    ULONG                          HwDeviceExtensionSize;
    ULONG                          StartingDeviceNumber;
    PVIDEO_HW_RESET_HW             HwResetHw;
    PVIDEO_HW_TIMER                HwTimer;
    PVIDEO_HW_START_DMA            HwStartDma;
    PVIDEO_HW_POWER_SET            HwSetPowerState;
    PVIDEO_HW_POWER_GET            HwGetPowerState;
    PVIDEO_HW_GET_CHILD_DESCRIPTOR HwGetVideoChildDescriptor;
    PVIDEO_HW_QUERY_INTERFACE      HwQueryInterface;
    ULONG                          HwChildDeviceExtensionSize;
    PVIDEO_ACCESS_RANGE            HwLegacyResourceList;
    ULONG                          HwLegacyResourceCount;
    PVIDEO_HW_LEGACYRESOURCES      HwGetLegacyResources;
    BOOLEAN                        AllowEarlyEnumeration;
    ULONG                          Reserved;
} VIDEO_HW_INITIALIZATION_DATA, *PVIDEO_HW_INITIALIZATION_DATA;

/* Imported from VIDEOPRT.SYS */
VAG_IMPORT ULONG VAG_STDCALL VideoPortInitialize(
    PVOID Argument1,
    PVOID Argument2,
    PVIDEO_HW_INITIALIZATION_DATA HwInitializationData,
    PVOID HwContext);

VAG_IMPORT VP_STATUS VAG_STDCALL VideoPortGetAccessRanges(
    PVOID HwDeviceExtension,
    ULONG NumRequestedResources,
    PVOID RequestedResources,
    ULONG NumAccessRanges,
    PVIDEO_ACCESS_RANGE AccessRanges,
    PVOID VendorId,
    PVOID DeviceId,
    PULONG Slot);

VAG_IMPORT PVOID VAG_STDCALL VideoPortGetDeviceBase(
    PVOID HwDeviceExtension,
    PHYSICAL_ADDRESS IoAddress,
    ULONG NumberOfUchars,
    UCHAR InIoSpace);

VAG_IMPORT VOID VAG_STDCALL VideoPortFreeDeviceBase(
    PVOID HwDeviceExtension,
    PVOID MappedAddress);

VAG_IMPORT VP_STATUS VAG_STDCALL VideoPortMapMemory(
    PVOID HwDeviceExtension,
    PHYSICAL_ADDRESS PhysicalAddress,
    PULONG Length,
    PULONG InIoSpace,
    PVOID *VirtualAddress);

VAG_IMPORT VP_STATUS VAG_STDCALL VideoPortUnmapMemory(
    PVOID HwDeviceExtension,
    PVOID VirtualAddress,
    PVOID ProcessHandle);

VAG_IMPORT USHORT VAG_STDCALL VideoPortReadRegisterUshort(
    PUSHORT Register);

VAG_IMPORT VOID VAG_STDCALL VideoPortWriteRegisterUshort(
    PUSHORT Register,
    USHORT Value);

VAG_IMPORT USHORT VAG_STDCALL VideoPortReadPortUshort(
    PUSHORT Port);

VAG_IMPORT VOID VAG_STDCALL VideoPortWritePortUshort(
    PUSHORT Port,
    USHORT Value);

VAG_IMPORT VP_STATUS VAG_STDCALL VideoPortSetRegistryParameters(
    PVOID HwDeviceExtension,
    PWSTR ValueName,
    PVOID ValueData,
    ULONG ValueLength);

VAG_IMPORT VOID VAG_STDCALL VideoPortZeroMemory(
    PVOID Destination,
    ULONG Length);

VAG_IMPORT VOID VAG_CDECL VideoPortDebugPrint(
    VIDEO_DEBUG_LEVEL DebugPrintLevel,
    PCHAR DebugMessage,
    ...);

#endif /* VAGVBE_VIDEOPRT_MIN_H */
