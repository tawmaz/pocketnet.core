# Release packaging — parity with pocketnetteam/pocketnet.core releases

Reverse-engineered from the `0.22.21` GitHub release assets (downloaded and
inspected 2026-12-15) and the upstream `Build` workflow + `Makefile` rules that
produce them. Implemented by `.github/workflows/release-packaging.yml`.

## 1. What the upstream release ships

`0.22.21` (tag `0.22.21`, built from commit `3b8539e0` "Restrict deploy-binaries
to 0.22 branch and production environment") has **five** assets:

| Asset | Type | Notes |
|---|---|---|
| `pocketnetcore_0.22.21-3b8539e_linux_x64_setup.deb` | Debian package | Package `pocketnetcore`, arch `amd64`, no maintainer scripts |
| `pocketnetcore_0.22.21-3b8539e_linux_x64.tar.gz` | tarball | `make install` tree under `./usr/local` |
| `pocketnetcore_0.22.21-3b8539e_linux_x64_daemon.bin` | ELF x86-64 | **byte-identical** to the tarball's `pocketcoind` (sha256 verified) |
| `pocketnetcore_0.22.21-3b8539e_win_x64_setup.exe` | NSIS installer | bundles the Qt wallet + daemon + cli |
| `pocketnetcore_0.22.21-3b8539e_win_x64_daemon.bin` | PE32+ x86-64 | **byte-identical** to the installer's `daemon/pocketcoind.exe` (sha256 verified) |

No macOS assets are published, even though the upstream workflow builds them.

### Naming convention

```
pocketnetcore_<VERSION>_<linux|win>_x64_<daemon.bin|setup.deb|setup.tar.gz|setup.exe>
```

`<VERSION>` comes from `share/version.sh`:

* `PACKAGE_VERSION` (from `build_msvc/pocketcoin_config.h`) **plus** `-<short-sha>`
  when HEAD is not exactly a tagged commit,
* the bare tag name when HEAD **is** the tagged commit and the tree is clean.

`0.22.21-3b8539e` = built one commit after the tag. The `Makefile` intermediates
use the configure-time `PACKAGE_VERSION` only (no sha); the workflow renames them.
Note the deb's internal `Version:` field is the configure `PACKAGE_VERSION`
(`0.22.21`), *without* the sha suffix.

On the `syncing_performance_optimization` branch the version is `0.23.0`
(bumped by `7f724cb3`, after the `0.22.21` tag), so artifacts are named
`pocketnetcore_0.23.0-<sha>_...` and the deb carries `Version: 0.23.0`.

## 2. Artifact contents (verified against the real 0.22.21 assets)

### linux tar.gz — `make install DESTDIR=release` tree (26 entries)

```
usr/local/bin/pocketcoin-qt            (64.7 MB, Qt GUI wallet)
usr/local/bin/pocketcoind              (35.2 MB, daemon)
usr/local/bin/pocketcoin-cli           ( 1.5 MB)
usr/local/bin/pocketcoin-tx            ( 1.8 MB)
usr/local/bin/bench_pocketcoin         (36.1 MB)
usr/local/include/pocketcoinconsensus.h
usr/local/lib/libpocketcoinconsensus.{so.0.0.0,so.0,so,a,la}   (so.0/so are symlinks)
usr/local/lib/pkgconfig/libpocketcoinconsensus.pc
usr/local/share/man/man1/pocketcoin-{cli,qt,tx}.1, pocketcoind.1
```

### linux setup.deb — same tree **plus** desktop integration (20 files)

* `DEBIAN/control` from `contrib/debian/control` with `Version:` sed-substituted
  (`Package: pocketnetcore`, `Maintainer: Pocketnet Team <core@pocketnet.app>`)
* `usr/local/share/applications/pocketnetcore.desktop` from
  `share/data/pocketnetcore.desktop` (`Version=` sed-substituted)
* `usr/local/share/pixmaps/pocketcoin.png`
* No postinst/prerm/etc. — plain `dpkg-deb -b -Zxz --root-owner-group`.

The tarball is created *before* the desktop files are added to `release/`, which
is why the tar.gz lacks them and the deb has them.

### win setup.exe — NSIS (LZMA solid, MUI wizard, English)

```
pocketcoin-qt.exe              (53.8 MB)   -> $INSTDIR
Readme.txt  (= doc/README_windows.txt)     -> $INSTDIR
LICENSE                           (= LICENSE) -> $INSTDIR
daemon/pocketcoind.exe          (30.9 MB)   -> $INSTDIR\daemon
daemon/pocketcoin-cli.exe       ( 2.2 MB)   -> $INSTDIR\daemon
```

Installs to `$LOCALAPPDATA\Programs\PocketnetCore`, registry key
`HKCU\SOFTWARE\Pocketnet Core (-bit)`, uninstaller via NSIS MUI.

## 3. How the Makefile produces them (`make deploy`)

`Makefile.am` `deploy:` dispatches per target:

* **Linux** (`POCKETCOIN_LINUX_INSTALLER`, generated `Makefile` ~line 1277):
  1. `make install DESTDIR=$PWD/release`
  2. `tar czf pocketnetcore_$(PACKAGE_VERSION)_linux_x64.tar.gz -C release .`
  3. add `release/DEBIAN/control` (from `contrib/debian/control`, Version sed),
     `release/usr/local/share/applications/pocketnetcore.desktop`,
     `release/usr/local/share/pixmaps/pocketcoin.png`
  4. `dpkg-deb -b -Zxz --root-owner-group release` → `..._linux_x64_setup.deb`
* **Windows** (`POCKETCOIN_WIN_INSTALLER`, ~line 1267):
  1. strip `pocketcoind`, `pocketcoin-qt`, `pocketcoin-cli`, `pocketcoin-tx`
     into `release/`
  2. `makensis` on the configure-generated `share/setup.nsi` (template
     `share/setup.nsi.in` with `@abs_top_srcdir@` / version substitutions)
* `daemon.bin` files are plain copies of `release/usr/local/bin/pocketcoind` /
  `release/pocketcoind.exe` made by the workflow.

## 4. Upstream pipeline vs. this fork

Upstream `.github/workflows/build.yml` (workflow_dispatch):

```
prepare -> build-linux -> \
        -> build-windows -> deploy-binaries (self-hosted runner `dev.core`,
        -> build-macos-*    copies everything to pocketnetteam's /data server)
```

The final `deploy-binaries` stage is upstream-only infrastructure. This fork's
equivalent is **`.github/workflows/release-packaging.yml`**:

* identical build recipe: `ubuntu:20.04` docker containers (glibc 2.31 floor,
  same as the reference release), `depends` system, `make deploy`;
* depends cache keys are the **same strings as build.yml** (`linux-depends-*`,
  `windows-depends-*`), so the two workflows share one cache;
* `package-release` job verifies the output against the 0.22.21 reference
  layout (file sets, daemon.bin sha256 equality, deb control fields, NSIS
  payload), writes `SHA256SUMS.txt`, and publishes a GitHub Release on this
  fork (prerelease by default; tag `v<version>` unless overridden);
* macOS jobs are skipped: no macOS assets in the reference release and no
  code-signing secrets on this fork.

Differences vs. `ci.yml` (the dev pipeline): ci.yml's windows job is `NO_QT=1`
(no GUI wallet) and uses system libs / different configure flags — fine for
testing, not for release parity. The packaging workflow builds with Qt
(depends Qt 5.15.14, boost 1.81.0) exactly like the reference release.

## 5. Usage

Actions → **Release packaging** → *Run workflow*:

* `ref` — branch/tag/sha to package (default: the dispatched ref)
* `release_tag` — release tag (default: `v<version>`, e.g. `v0.23.0-b63a059f`)
* `prerelease` — mark as prerelease (default: yes)

Re-running with an existing tag replaces that release.

## 6. Caveats

* **First run is slow**: no Actions cache exists yet on this fork, so depends
  builds from scratch (boost 1.81; Qt 5.15.14 for windows — expect hours on the
  windows job). Later runs restore the cache.
* **Boost version risk**: the branch's websocket code was migrated to the modern
  Boost.Asio API and is tested against brew boost 1.92 in `ci.yml`; depends pins
  **1.81.0**. The migration uses version-conditional helpers, so 1.81 should
  compile, but if a build job fails in websocket code, look there first.
* **Dead boost download host (fixed here)**: `depends/packages/boost.mk` pointed
  at `boostorg.jfrog.io`, which JFrog deactivated (302 →
  `landing.jfrog.com/reactivate-server`). Repointed to `archives.boost.io`,
  verified to serve a byte-identical `boost_1_81_0.tar.bz2` (sha256 `71feeed9…`
  matches). This breaks *any* current depends build, upstream's `build.yml`
  included.
* **CA bundle in the build container (fixed here)**: the docker steps use
  `--no-install-recommends`, and `ca-certificates` is only a *Recommends* of
  `curl` on focal — so it was skipped and every HTTPS download in depends failed
  with `curl: (77)`. `ca-certificates` is now installed explicitly.
* **depends invocation**: the docker steps use `make -C depends …` rather than
  upstream's `cd depends && make … && cd ..`. The `&&`-list form does **not**
  abort under `set -e` when `make` fails (make is not the last command in the
  list), so the script stayed in `depends/` and the next `./autogen.sh` failed
  with a misleading "No such file or directory" (exit 127). `make -C depends`
  keeps the CWD clean and fails fast.
* **mingw link flags**: upstream's recipe (no `LIBS=-lbcrypt`) built the 0.22.21
  release in the same `ubuntu:20.04` container; `ci.yml` only needs `-lbcrypt`
  on newer mingw-w64 headers. If the windows link fails on `BCrypt*` symbols,
  add `LIBS=-lbcrypt` to the configure line.
* The `bench_pocketcoin` presence in the tarball depends on the configure flags
  (the verification step warns but does not fail on it).
