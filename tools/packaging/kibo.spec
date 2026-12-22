Name: kibo
Version: %{app_version}
Release: 1
Summary: Kibo desktop
License: AGPL-3.0-only
Requires: libX11, libX11-xcb, libxcb, libXcursor, libXi, libxkbcommon, libxkbcommon-x11
Requires: fontconfig, libwayland-client, libwayland-egl, liberation-sans-fonts, liberation-mono-fonts, bubblewrap
Recommends: xdg-desktop-portal, xdg-utils, mesa-vulkan-drivers

%description
Kibo desktop workspace for HTTP projects.

%install
mkdir -p "%{buildroot}"
cp -a "%{_sourcedir}/usr" "%{_sourcedir}/opt" "%{buildroot}/"

%files
/opt/kibo
/usr/local/bin/kibo
%{_datadir}/applications/kibo.desktop
%{_datadir}/icons/hicolor/256x256/apps/kibo.png
%license %{_datadir}/licenses/kibo/LICENSE
