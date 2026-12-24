Name: veloce
Version: %{appver}
Release: 1
Summary: Veloce desktop network client
License: GPL-3.0-only
URL: https://github.com/frank-vpl/Veloce-Desktop
Requires: gtk3, webkit2gtk4.1, glib2, polkit, gsettings-desktop-schemas, nftables
Recommends: libayatana-appindicator-gtk3
AutoReqProv: no
%global debug_package %{nil}
%global __os_install_post %{nil}
%description
Tauri desktop application with an embedded Hiddify Core.
%install
cp -a "%{stage}/usr" "%{buildroot}/"
%files
/usr/bin/veloce
/usr/lib/veloce
/usr/share/applications/Veloce.desktop
/usr/share/icons/hicolor/256x256/apps/veloce.png
/usr/share/doc/veloce
