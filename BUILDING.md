## Building OpenJKDF2

Building is currently tested primarily on Arch Linux, Ubuntu 20.04, and MacOS Monterey. Windows releases are cross-compiled using MinGW, however MSVC/Visual Studio is supported.

### 1) Install dependencies

<details>
  <summary>Arch Linux Dependencies</summary>

```
# All
pacman -S git cmake base-devel make python python-pip bison imagemagick gtk3 openssl protobuf zsh libpng curl
pip3 install cogapp

# Win32/MinGW
pacman -S mingw-w64

# Linux 32-bit
pacman -S multilib-devel lib32-sdl2 lib32-sdl2_mixer lib32-glew lib32-openal

# Linux 64-bit
pacman -S clang sdl2 sdl2_mixer glew openal

# WebAssembly
pacaur -S emscripten
```
</details>

<details>
  <summary>Ubuntu Dependencies</summary>

```
# Make sure everything is up to date before installing new dependencies
sudo apt-get update
sudo apt-get upgrade

# All
sudo apt install git build-essential cmake make python3 python3-pip bison imagemagick libgtk-3-dev protobuf-compiler zsh libpng-dev libcurl-dev
pip3 install cogapp

# On some Ubuntu versions (22.04?)
sudo apt install libstdc++-12-dev

# Win32/MinGW
sudo apt install mingw-w64

# Linux 32-bit
# TODO find equivalents: multilib-devel lib32-sdl2 lib32-glew lib32-openal

# Linux 64-bit
sudo apt install clang libsdl2-dev libsdl2-mixer-dev libopenal-dev libglew-dev libssl-dev libprotobuf-dev

# WebAssembly
# TODO find equivalents: emscripten

# Flatpak
sudo apt install flatpak qemu-user-static
flatpak remote-add --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
flatpak install flathub org.freedesktop.Platform/aarch64/22.08 org.freedesktop.Sdk/aarch64/22.08
flatpak install flathub org.freedesktop.Platform/x86_64/22.08 org.freedesktop.Sdk/x86_64/22.08
```

Add the following to the end of ~/.bashrc:
```
export PATH=$PATH:~/.local/bin
```
</details>

<details>
  <summary>MacOS Dependencies</summary>

Before starting, install Xcode. This is required for OpenGL headers, among other things. For packaging a Universal build on ARM64 Macs, all `brew` steps should be done both natively and with an x86_64 prefix (see [here](https://gist.github.com/progrium/b286cd8c82ce0825b2eb3b0b3a0720a0) for how to set that up).
```
# All
brew install git cmake make python3 imagemagick
pip3 install cogapp generate-iconset

# After installing cogapp, make sure the following is in your ~/.zshrc:
# export PATH=$PATH:$HOME/Library/Python/3.8/bin

# Win32/MinGW building
brew install mingw-w64

# MacOS 64-bit
brew install openal-soft sdl2 sdl2_mixer glew openssl@1.1 protobuf libpng libmodplug

# WebAssembly
brew install emscripten
```
</details>

<details>
  <summary>Windows Dependencies</summary>

Download and install [Python 3.8](https://www.python.org/downloads/release/python-380/) (be sure it is added to your PATH when installing).

Install [cog](https://nedbatchelder.com/code/cog/index.html#h_installation) using pip (`pip3 install cogapp`). You may need to specify `pip` instead of `pip3`.

Download and install the OpenAL 1.1 SDK from [here](https://www.openal.org/downloads/). Then, add `OPENALDIR` to your system environment variables as `C:\Program Files (x86)\OpenAL 1.1 SDK`.

Download and install the latest CMake from [here](https://cmake.org/download/), or use Visual Studio 2022 which includes CMake support.

</details>

### 2) Compile the desired target

<details>
  <summary>Optional retail Jedi Knight TCP/IP on Linux, macOS or MinGW Win64</summary>

Valve GNS stays first in the menu. The default build has no OpenDPlay dependency.
To add **DirectPlay TCP/IP (retail JK)**, install [OpenDPlay](https://github.com/CodaLilitari/OpenDPlay)
0.1.1 or later in the 0.1 series for the same target and architecture. From
the OpenJKDF2 checkout with its submodules and platform dependencies installed,
a native build looks like this.

```sh
git clone https://github.com/CodaLilitari/OpenDPlay.git ../OpenDPlay
git -C ../OpenDPlay checkout 49c74fe7d2f16958e0a235d40e6a31cef29db21f
cmake -S ../OpenDPlay -B ../odp-build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build ../odp-build
cmake --install ../odp-build --prefix "$PWD/../odp-prefix"
CC=clang CXX=clang++ cmake -S . -B ../jk-retail-build -DOPENJKDF2_ENABLE_DIRECTPLAY=ON -DCMAKE_PREFIX_PATH="$PWD/../odp-prefix"
cmake --build ../jk-retail-build --parallel 4
```

For cross-compilation, use the matching toolchain for both builds and point
`OpenDPlay_DIR` at the installed directory containing `OpenDPlayConfig.cmake`.
The option requires a build with GNS enabled.

Choose the retail provider under **Multiplayer → Host** or **Join**. Enter the
host's IPv4 address without a port. Use matching JK multiplayer data on a
trusted LAN. Peers need direct connectivity, including UDP 47624 for discovery.
Older DirectX providers can choose dynamic ports. Use a throwaway password
because DirectPlay sends it in clear text. GNS and DirectPlay are separate
sessions. This option covers JK, excluding co-op and Mysteries of the Sith.
After a disconnect, a full retail host may keep the slot until it times out.

OpenDPlay uses Apache 2.0 with an [AI attribution addendum](https://github.com/CodaLilitari/OpenDPlay/blob/main/LICENSE-ADDENDUM.md).
If distributing an enabled build, include its `LICENSE`, `LICENSE-ADDENDUM.md`
and `NOTICE` from `share/licenses/OpenDPlay` in the OpenDPlay install prefix.
</details>

<details>
  <summary>64-bit Linux/SDL2</summary>

64-bit Linux supports both x86_64 and ARM64 targets, and has been tested on Intel, NVIDIA and V3D (Raspberry Pi 4) graphics cards. **GCC <11.1 is currently not supported due to crashes, use clang instead.**

```
git clone https://github.com/shinyquagsire23/OpenJKDF2.git
cd OpenJKDF2
git submodule update --init

export CC=clang
export CXX=clang++

chmod +x build_linux64.sh
./build_linux64.sh
LD_LIBRARY_PATH=build_linux64 ./build_linux64/openjkdf2
```
</details>

<details>
  <summary>64-bit Windows/SDL2, using MinGW</summary>

64-bit Windows can be cross-compiled from Linux or MacOS, and has been tested on Intel and NVIDIA graphics cards.

```
git clone https://github.com/shinyquagsire23/OpenJKDF2.git
cd OpenJKDF2
git submodule update --init

chmod +x build_win64.sh
./build_win64.sh
```
</details>

<details>
  <summary>MacOS SDL2</summary>

A full, universal MacOS appbundle can be created on ARM64 Macs using
```
git clone https://github.com/shinyquagsire23/OpenJKDF2.git
cd OpenJKDF2
git submodule update --init

./distpkg_macos.sh
```

Otherwise, a plain binary and single-architecture appbundle can be compiled using:
```
chmod +x ./.github/build_macos.sh
./.github/build_macos.sh
```
</details>

<details>
  <summary>iOS SDL3/ANGLE</summary>

iOS renders through [ANGLE](https://chromium.googlesource.com/angle/angle)'s Metal backend, which is **not** built by this repo. Point `ANGLE_ROOT` at a tree that already has `include/` plus `out/ios/` and/or `out/ios-sim/` containing `libEGL.framework` and `libGLESv2.framework`:

```
cd <your angle checkout>
gn gen out/ios --args='is_debug=false target_os="ios" target_cpu="arm64" \
    target_environment="device" ios_enable_code_signing=false \
    angle_enable_vulkan=false angle_enable_swiftshader=false'
autoninja -C out/ios libEGL libGLESv2
# ...and target_environment="simulator" into out/ios-sim for the Simulator slice.
```

Then:

```
git clone https://github.com/shinyquagsire23/OpenJKDF2.git
cd OpenJKDF2
git submodule update --init

export ANGLE_ROOT=<your angle checkout>       # or vendor it at 3rdparty/angle
./build_ios.sh                                # device  -> OpenJKDF2-iOS.app
IOS_PLATFORM=SIMULATOR ./build_ios.sh         # sim     -> OpenJKDF2-iOS-Simulator.app
```

Running in the Simulator:

```
xcrun simctl boot "<device name>"
xcrun simctl install booted OpenJKDF2-iOS-Simulator.app
xcrun simctl launch --console booted org.openjkdf2.openjkdf2
```

Game assets go in the app's `Documents/jk1` (or `Documents/mots`) directory. They can be copied in over Finder file sharing or the Files app.

The default deployment target is **iOS 18.0**, and Signing is ad-hoc by default. For a device build, export `IOS_CODESIGN_IDENTITY` (e.g. `"Apple Development: you@example.com (XXXXXXXXXX)"`), `IOS_BUNDLE_ID` matching your provisioning profile, and `IOS_ENTITLEMENTS` pointing at an entitlements file for that profile. Note that an ad-hoc signature with entitlements is rejected at launch, which is why entitlements are opt-in.

</details>

<details>
  <summary>Emscripten/WebAssembly</summary>

WASM builds are semi-supported, but break often. The last tested tag for WASM is `v0.2.0`.

```
mkdir -p wasm_out
```

Copy your `episode/` and `resource/` directory to `wasm_out`, then

```
chmod +x ./build_run_openjkdf2_wasm.sh
./build_run_openjkdf2_wasm.sh
```
</details>

<details>
  <summary>x86 Linux/SDL2, mmap blobs</summary>

OpenJKDF2 supports an experimental hybrid compilation for Linux/SDL2 which uses `JK.EXE` for any unimplemented functions. Compile using: 

```
mkdir -p build_blobs
cd build_blobs

cmake .. -DOPENJKDF2_USE_BLOBS=true
make -j10
``` 

then copy `openjkdf2` to the same directory as JK.EXE and run it. *JK.EXE version 1.0.0 is required in order to use blobs!*

`mmap` is used to maintain all `.rodata`, `.data`, and `.bss` variables in the same addresses as `JK.EXE`, and if `openjkdf2` invokes an unimplemented function, it will jump to the mapped `JK.EXE` implementation.
</details>

<details>
  <summary>32-bit Linux/SDL2, blobless</summary>

```
mkdir -p build
cd build

cmake .. --toolchain ../cmake_modules/toolchain_linux_32.cmake
make -j10
```
</details>

<details>
  <summary>x86 Win32/MinGW hook DLL</summary>

`./build.sh`
</details>

<details>
  <summary>x86_64 Visual Studio 2022 Project</summary>

Clone the repository using git, then initialize subrepositories (`git submodule update --init`). Then open VS 2022 and select `Open a local folder`. Right click CMakeLists.txt and select `Configure OpenJKDF2` until it succeeds (for some reason it errors a few times initially on SDL2_mixer, etc). Once it succeeds, right click CMakeLists.txt and select `Build`. 

After it builds you can set it as a startup item, from there it should work and debug as expected.

Sometimes if there are significant CMake changes, you may need to right-click `CMakeLists.txt` and select `Delete Cache and Reconfigure`. You may also need to make sure subrepositories are up to date using `git submodule update` before reconfiguring.
</details>

<details>
  <summary>x86_64 Windows MSVC/Visual Studio Project (Legacy, deprecated)</summary>

Run the CMake GUI and select the `OpenJKDF2/` directory for your sources. Create `OpenJKDF2/build` and set it as your build folder. Click `Configure` until it succeeds (for some reason it errors a few times initially), then click `Generate` and `Open Project`.

You'll probably want to set `openjkdf2-64` as the default project, from there it should work and debug as expected.
</details>

<details>
  <summary>Nintendo DSi</summary>

See [here](https://blocksds.skylyrac.net/docs/setup/) for setting up BlocksDS environment, then

`./build_twl.sh`
</details>


<details>
  <summary>Dreamcast</summary>

See [here](https://dreamcast.wiki/Getting_Started_with_Dreamcast_development) for setting up KallistiOS environment, then

`brew install ` TODO I need to catalogue everything

`./build_dreamcast.sh`
</details>

