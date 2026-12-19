# Building Deskflow

Deskflow has the following minimum build requirements.
    - [cmake] 3.24+
    - [Qt] 6.7.0+
    - [openssl] 3.5+ with Ed25519 and X25519MLKEM768
    - Linux builds need libseccomp 2.5+ development files, pkg-config and Linux userspace headers with Landlock ABI 4 (6.7+)
    - libsecret-1 development files and an unlocked Secret Service for GUI identity generation on BSD
    - Linux builds need the development files for polkit-gobject-1, gio-unix-2.0 and libacl
    - [libportal] 0.9.1+ (linux, bsd)
    - [libei] 1.3+ (linux, bsd)

> ^ Will be fetched if not found on the host system.

By default a build of Deskflow will: 
     - The GUI application `deskflow`
     - The Core application `deskflow-core`
     - Documentation if [doxygen] was found on your system
     - Tests that will be run as part of the build process

## Configuration

Deskflow supports the following CMake options:

|         Option           |            Description                  |   Default Value    | Additional requirements |
:-------------------------:|:---------------------------------------:|:------------------:|:-----------------------:|
| BUILD_DEV_DOCS           | Build development documentation         | OFF                | `Doxygen` |
| BUILD_GTK_GUI            | Build the GTK interface on Linux or BSD | ON when available  | GTK 4.12+, libadwaita 1.5+ |
| BUILD_INSTALLER          | Build installers/packages               | ON                 | |
| BUILD_TESTS              | Build unit tests and legacy tests       | ON                 | |
| BUILD_X11_SUPPORT        | Build X11 backend (Linux and BSD only)  | ON                 | `x11 libs`|
| BUILD_OSX_BUNDLE         | Build an app bundle (macOS only)        | ON                 | |
| ENABLE_COVERAGE          | Enable test coverage                    | OFF                | `gcov` |
| SKIP_BUILD_TESTS         | Skip running of tests at build time     | OFF                | |
| VCPKG_QT                 | Build Qt w/ vcpkg (Windows only)        | OFF                | |
| CLEAN_TRS                | Remove obsolete strings from tr files   | OFF                | |
| APPLE_CODESIGN_DEV       | Apple codesign cert ID for development  | Not set            | | 

Example cmake configuration:
`cmake -S. -Bbuild -DCMAKE_INSTALL_PREFIX=<INSTALLPREFIX>`

### GTK on Linux and BSD

Install the GTK 4 and libadwaita development packages alongside the core dependencies above. On Arch Linux the packages are `gtk4` and `libadwaita`. CMake detects them through `pkg-config` when you first configure a build directory. Use `-DBUILD_GTK_GUI=ON` to require GTK or `-DBUILD_GTK_GUI=OFF` to select Qt Widgets.

```sh
cmake -S . -B build/gtk -G Ninja -DBUILD_GTK_GUI=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build/gtk
```

Both Linux interfaces use `pkg-config` to locate the network isolation and setup dependencies. Sharing requires an active logind session and both system and session D-Bus connections. See [manual clipboard sharing](../LinuxHardening.md#send-one-clipboard-item) for Wayland portal requirements.

| Distribution | Required packages |
| --- | --- |
| Arch | `libseccomp polkit acl glib2 systemd` |
| Debian | `libseccomp-dev libpolkit-gobject-1-dev libacl1-dev libglib2.0-dev systemd` |
| Fedora and openSUSE | `libseccomp-devel polkit-devel libacl-devel glib2-devel systemd` |

For a Linux system package, configure with `-DCMAKE_INSTALL_PREFIX=/usr`. The system bus activation file embeds the configured helper path. Stage packaging with `DESTDIR` so the installed path matches. The package must include the root-owned helper in the configured libexec directory, system bus service and permissions under `share/dbus-1`, and the network, pairing and identity authorization actions under `share/polkit-1/actions`. The helper runs on demand through the system bus and needs no setuid bit. The desktop session must provide a Polkit authentication agent.

For sharing, install the matching system package including the `deskflow-identity` binary, its system bus service and permissions, `lib/sysusers.d/deskflow-id.conf` and `lib/systemd/system/deskflow-identity.service`. Ensure the package manager runs systemd-sysusers and reloads systemd and bus configuration. The service starts on demand. Only the configured, root-owned installed core can request signing access.

On Arch, quit Deskflow before updating so the input workers restart with the new core. From the repository root after building, run `makepkg` as your normal user. Review [identity migration](../LinuxHardening.md) before switching computers.

```sh
(cd build/gtk && makepkg --force --install)
pacman -Q deskflow-git
/usr/bin/deskflow-core --version
/usr/bin/deskflow
```

When Git cannot find a version tag, Arch packages include the commit count and short Git hash after `.9999`. Rerun the CMake configure step after changing commits to refresh the version. For a two-machine test on the same architecture, install the same package file on both machines and compare the installed versions. Local edits before a commit share the same Git hash.

Both interfaces use the same settings, screen layouts, shortcuts and pairings. Keep `deskflow-core` beside `deskflow`. GTK and libadwaita draw the interface. The shared controller uses Qt Core and Network, and the Linux core also uses Qt DBus and Qt Gui for platform integration and image handling. A GTK build with `-DBUILD_TESTS=OFF` skips Qt Test and LinguistTools.

Run `ctest --test-dir build/gtk/src/unittests --output-on-failure` to repeat the tests. The GTK tests use a temporary profile and a test core that runs Deskflow's IPC server without capturing input. They exercise pairing in both roles, cancellation, restart, permission changes and revocation.

On Linux, `LinuxNetworkTests` exercises the kernel restrictions and broker on IPv4 and IPv6 loopback. To also test paired and revoked TLS sessions through the production policy file and GUI-to-core descriptor transfer, use Bubblewrap with unprivileged user namespaces enabled. The script creates a private network namespace and a temporary policy. It needs no access to the host policy.

```sh
sh src/unittests/net/isolated-lan.sh build/gtk/src/unittests/net/SecureSocketTests
```

On Linux, `PrivateChannelTests` covers process identity, replay, descriptor handling, transfer seals and role-specific restrictions. Run the clipboard worker case separately with Bubblewrap and a build with libportal clipboard support. The test uses a temporary system grant and anonymous pipes. It checks single-use snapshot retrieval, separation of received clipboard data, size limits, private-key filtering and revocation. It needs no running compositor, real clipboard or administrator access.

```sh
sh src/unittests/net/isolated-desktop.sh build/gtk/src/unittests/net/PrivateChannelTests
```

With Wayland support enabled, test the input worker against a private D-Bus portal. The fixture requires Bubblewrap, D-Bus tools, Python 3 with dbus-python and PyGObject. It delivers the layout after the portal reports its zones, checks right-edge activation, disables capture, then enables the bottom edge. It also verifies rejection of an invalid direction, pointer-only capabilities and shutdown on lock, suspend and logout. With libportal support for InputCapture v2, clipboard and global shortcuts, it checks that a synthetic clipboard change and pointer crossing produce no read, a repeated shortcut press produces one read and the emergency shortcut stops the worker. No running compositor is required.

```sh
sh src/unittests/net/isolated-wayland.sh build/gtk/src/unittests/net/PrivateChannelTests
```

To exercise the exported firewall examples, run `sh src/unittests/net/isolated-firewall.sh`. It uses Bubblewrap, util-linux, iproute2, nftables and Python 3 to create two private network namespaces and a virtual Ethernet pair. It checks each end separately and leaves the host firewall unchanged.

The GTK tests use a temporary pairing store. The service test covers administrator grants, prompt-free reductions, concurrent revocation, stale approvals and unsafe pairing files. To exercise the actual policy writer and its authorization requests without touching the host, use the following optional test on Linux. It runs with a mock Polkit authority, private bus, virtual interface and temporary `/etc`. It requires Bubblewrap, iproute2, D-Bus tools, `gdbus`, `getfacl`, Python with dbus-python and PyGObject, and a kernel supporting dummy interfaces in user namespaces.

```sh
sh src/unittests/gui/gtk/isolated-setup.sh build/gtk/bin/deskflow-network-setup
```

The Linux identity test runs the real signer and broker under distinct user IDs on a private bus. It checks caller isolation, both TLS roles, a copied channel, malformed requests, stale fingerprints, rotation and file permissions. It needs Bubblewrap, util-linux with `unshare --map-auto`, configured subordinate UID and GID ranges, D-Bus tools, OpenSSL and dbus-python. Run without sudo.

```sh
sh src/unittests/net/isolated-identity.sh build/gtk/bin/deskflow-identity build/gtk/bin/deskflow-network-setup
```

With no display, GtkTests skips the interactive cases. To require those cases on a headless Linux machine, install Xvfb, xauth and a font, then run the same display setup as the Arch CI job.

```sh
DESKFLOW_TEST_REQUIRE_GTK_DISPLAY=1 DESKFLOW_TEST_ISOLATED_X11=1 \
  GTK_A11Y=none GDK_BACKEND=x11 \
  GSK_RENDERER=cairo GDK_DISABLE=gl,vulkan GSETTINGS_BACKEND=memory \
  xvfb-run -a ctest --test-dir build/gtk/src/unittests -R '^(GtkTests|XWindowsClipboardTests)$' --output-on-failure
```

Set `DESKFLOW_TEST_ISOLATED_X11=1` only inside a disposable display. The X11 ownership test replaces the primary selection on that display.

### Windows Configuration

 It is recommended to use vcpkg to install the dependencies. The first time you configure Deskflow, all dependencies other than Qt will be built. If you don't want to use vcpkg, you must manually setup the dependencies. However, that will not be covered by this document.
 
#### Windows and Qt

 There are two ways you can install [Qt] on Windows (vcpkg or Qt online installer). The default configuration expects you to use the Qt online installer. You should not install Qt in both ways, as having both can cause some weird things to happen, like Qt getting libs from one install and plugins from the other. When switching between them, remove the previous install first.
 
##### System Qt

 1. Download and install the [Qt] online installer from their website.
 2. Add the path of Qt's cmake files to your system path (skipping this may require you provide this path to cmake via `Qt6_DIR` at configure time).
   - Often: `C:\Qt\<version>\<msvcinfo>\lib\cmake`
 3. Add the path of Qt's binary tools to your system path.
   - Often: `C:\Qt\<version>\<msvcinfo>\bin`

##### vcpkg managed Qt

 1. Add the option `-DVCPKG_QT=ON` to your cmake configuration command (i.e `cmake -S. -Bbuild -DVCPKG_QT=ON ...`) or if using an IDE, look for the option where you configure the project, have the IDE run cmake again.
 2. Once the configuration starts, you should see a lot more packages vcpkg will build. Building Qt takes a long time (potentially hours), so go find something else to do for a while.
 3. If you want to use the system Qt again, you must delete the `vcpkg.json` generated in the project root and the `build` folder and reconfigure the project from scratch.


### macOS codesign

The code signing option `APPLE_CODESIGN_DEV` is only for local development and not intended for distributed bundles. 

Signing for local development and signing for the distribution bundle must be different because of development entitlements which are unlikely to be safe for use in production. It is impractical (i.e. very slow and cumbersome) to use the distribution bundle for local development. When developing locally, the app bundle is partial and does not contain dependencies and uses external libs, e.g. installed with Homebrew; the entitlements allow those external libs to be loaded which is not allowed by default.

For development codesign:

1. Install Xcode
2. Go to Settings -> Accounts
3. Add your account (requires a free Apple Developer ID)
4. Manage certificates -> Add -> Apple Development
5. To get your ID, run: `security find-identity -v -p codesigning login.keychain-db`
6. Pass the ID to CMake, e.g. `-DAPPLE_CODESIGN_DEV=Apple Development: bob@exmaple.com (KLGSJHLFXY)`
7. Configure and build
8. To verify, run: `codesign -d -r- build/bin/Deskflow.app`

## Build

After configuring you should be able to run make to build all targets.

`cmake --build build`

## Install

 To test installation run `DESTDIR=<installDIR> cmake --install build` to install into `<installDir>/<CMAKE_INSTALL_PREFIX>`

 Running `cmake --install build` will install to the `CMAKE_INSTALL_PREFIX`

## Making Deskflow packages

 Deskflow can generate several packages using `cpack`.
 
 To generate packages build the `package` or `package_source` target.

 Example: ` cmake --build build --target package package_source` would generate both package and package source packages.
 
 Deskflow can generate several package types depending on the system. 
 
 Archive-based packages should work on all platforms. On Linux deb and rpm info is set up, Flatpaks can be generated from the included file in deploy/linux and a `PKGBUILD` for Arch linux is generated in the build folder. On macos a dmg file will be created and signed. For windows WiX can be used to create an installer.
 
[Qt]:https://www.qt.io
[doxygen]:http://www.stack.nl/~dimitri/doxygen/
[cmake]:https://cmake.org/
[openssl]:https://www.openssl.org/
[libei]:https://gitlab.freedesktop.org/libinput/libei
[libportal]:https://github.com/flatpak/libportal
