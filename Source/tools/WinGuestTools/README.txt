Virtual Aero Glass - Windows Guest Tools
==========================================

Run InstallTools.bat as Administrator to install:
1. Driver test certificate (WDKTestCert.cer -> Root & TrustedPublisher)
2. Windows testsigning boot policy (bcdedit /set testsigning on)
3. WDDM 1.1 Aero Glass display driver (viogpu3d.sys + neptune_umd.dll + neptune_umd_x86.dll)
4. WebClient shared-folder configuration (auto-mount drive Z:)
5. Virtual Aero Glass Guest Agent (clipboard sync, drag-and-drop, IP reporting, graceful shutdown)

Command-line options:
  InstallTools.bat /quiet /norestart
