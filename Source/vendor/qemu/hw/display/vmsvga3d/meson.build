# NOTE (SVGA3D / qemu-vmvga): vmware_vga.c is a single translation unit that
# #includes vmware_vga_gmr.c and vmware_vga_3d.c (and its dxvk/vgpu fragments).
specific_ss.add(when: 'CONFIG_VMWARE_VGA', if_true: [files('vmware_vga.c'), pixman])
if host_os == 'darwin'
  system_ss.add(when: 'CONFIG_VMWARE_VGA',
                if_true: [files('vmware_vga_overlay.m', 'vmware_vga_metal.m'),
                          dependency('appleframeworks',
                                     modules: ['Foundation', 'QuartzCore', 'Metal',
                                               'IOSurface', 'CoreVideo'])])
endif
