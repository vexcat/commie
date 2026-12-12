# commie

Searchable database of Windows COM/WinRT interfaces (methods, vtable offsets) and GUIDs,
published as compressed static assets plus a small Cloudflare Worker.

## Pipeline

```sh
# 1. Windows SDK + CRT + ATL headers/libs (accepts the Microsoft SDK license)
X="xwin --accept-license --manifest-version 18 --cache-dir vendor/xwin-cache --include-atl"
$X download && $X unpack && $X splat --copy --output vendor/sysroot

# 2. Packages from the same VS manifest that xwin does not unpack
cargo run --release -- fetch-winmd          # WinRT .winmd -> vendor/winmd/
cargo run --release -- fetch-netfx          # .NET Framework SDK (cor.h, metahost.h, corprof.h, .tlb) -> vendor/netfx/

# 3. Extract
cargo run --release -- sdk                  # -> out/sdk/sdk.json, out/sdk/status.json
cargo run --release -- winmd                # -> out/winmd.json
cargo run --release -- tlb                  # SDK + .NET SDK type libraries -> out/tlb.json

# 4. Merge + write site assets
cargo run --release -- build                # -> out/site/{data,static}

# Local preview (stands in for the worker)
python3 scripts/dev.py out/site 8787 [host]   # host defaults to 127.0.0.1
```

Requires `clang-cl`, `lld-link`, `clang++` with clang/LLVM development headers (`clang-devel`, `llvm-devel`) and `xwin`.

Windows corpus (registrations, proxy/stub tables):

```sh
# wimlib, built locally (no root needed)
curl -LO https://wimlib.net/downloads/wimlib-1.14.4.tar.gz && tar xzf wimlib-1.14.4.tar.gz
(cd wimlib-1.14.4 && ./configure --prefix=$PWD/../vendor/tools --without-fuse --without-ntfs-3g && make -j && make install)

cargo run --release -- win-extract --iso Windows11.iso --lof LOF.iso --out vendor/windows/<build>
cargo run --release -- win-reg --corpus vendor/windows/<build>   # -> out/winreg.json (used by build)
cargo run --release -- win-proxy --corpus vendor/windows/<build> # -> out/proxy.json (used by build)
cargo run --release -- win-symbols --corpus vendor/windows/<build> # PDB publics of every x64 binary
cargo run --release -- win-impl --corpus vendor/windows/<build>  # -> out/impl.json (used by build)
cargo run --release -- win-qi --corpus vendor/windows/<build>    # -> out/qi.json (used by build)
cargo run --release -- win-names --corpus vendor/windows/<build> # -> out/names.json (used by build; after win-impl, win-qi)
```

Also requires `7z`, `wine` and `x86_64-w64-mingw32-gcc`.

### `sdk`: compile headers, read PDBs

For every top-level header in the SDK's `um/`, `shared/` and `winrt/`, ATL's `atl*.h` (as `atl/…`)
and the .NET Framework SDK's `Include/um` (as `netfx/…`, skipped if not fetched), a translation unit
`#define INITGUID` + `<windows.h>` + the header is compiled once with
`clang-cl /Z7 -fno-eliminate-unused-debug-types` and linked with `lld-link /debug` into a DLL/PDB:

* the **PDB** gives classes with vtables (`LF_ONEMETHOD`/`LF_METHODLIST` introducing-virtual
  entries; x64 offsets, x86 is `offset / 2`) and each one's defining header (`LF_UDT_SRC_LINE`);
* the **DLL** gives the values of `DEFINE_GUID` / `DEFINE_PROPERTYKEY` constants, read at each
  data symbol's section:offset;
* the **`commie-uuids` clang plugin** (`plugin/commie_uuids.cpp`, built against the installed
  clang at the start of each run) lists every record declared with `__declspec(uuid(…))`: IIDs,
  coclasses (`class DECLSPEC_UUID(…) X;`, kept as `coclass`) and ksmedia-style named GUIDs
  (`DEFINE_GUIDSTRUCT`, a uuid'd `struct`, kept as `guid`). It runs alongside code generation and
  prints names the way clang's CodeView emitter does, so they match the PDB.

The ~360 WinRT namespace headers (`winrt/Windows.*.h`) are compiled as **one batch**: each pulls in
~100 other namespace headers, so one at a time they cost thousands of CPU-seconds; together, ~20 s.
A batch that fails is split in half until every part compiles (`--no-batch` disables it).

A type's identity is (IID, name) when it has an IID, otherwise its name; WinRT `ABI::` types are
always keyed by name. So unrelated interfaces that share a name (`IResourceManager` in strmif.h and
TxDtc.h, ADO's current and backcompat headers) are all kept, while the same interface seen by many
units is one type. Each type is taken from the unit containing its defining header, else from the
first unit that saw it. Bases are recorded with the IID they have in that translation unit
(`base_guids`), so vtables and links resolve to the right one; `sdk.json`'s `uuids` is a list of
`{name, guid, tag}` and may repeat a name. The plugin names records as CodeView does: scoped only by
enclosing namespaces/records, so a declaration inside `extern "C" {}` is global even when a header
was included inside a namespace (CDOSys.h includes ocidl.h inside `namespace CDO`).

Headers that don't compile with the plain prelude are retried with others, in order: without
`INITGUID` (GUID redefinitions); with common prerequisites (winsock2, ole2, ks/ksmedia, d3d9, lm, …);
plus ATL (`atlbase.h`/`atlcom.h`); plus `cor.h`. Alternatives are probed syntax-only (`/Zs`).
`status.json` records which prelude worked (tried first next run) and, for failures, a hash of the
header and preludes: an unchanged failure only retries the plain prelude. Failures are listed in
`status.json`; per-unit times and a phase breakdown in `timings.json`.

The preludes are precompiled (`/Yc`, with `-fpch-debuginfo` so the PCH object, linked into every DLL,
carries their debug types). Headers inside a prelude's own include closure compile against the inline
prelude instead: against the PCH their TU would be empty. Thread-safe statics are disabled
(`/Zc:threadSafeInit-`): their TLS references can't be linked without a CRT.

Options: `--filter <substr>`, `--sample N` (every Nth header, for timing), `--keep` (work files),
`--no-pch`, `--no-batch`.

### `winmd`

Reads `UnionMetadata/Windows.winmd`: interfaces and delegates (IID from `GuidAttribute`, slots
starting after IInspectable/IUnknown, parameter names), plus runtime classes (default, static and
factory interfaces). When building, a non-generic WinRT interface is merged with its
`ABI::…` header type by IID.

### `tlb`

Reads MSFT-format type libraries: `.tlb`/`.olb` files and `TYPELIB` resources in PE files
(`.dll`/`.ocx`/`.exe`; the .NET SDK's x64 `.tlb` files are PE files of this kind). Takes any
files or directories as arguments; by default the SDK's `lib/um/x86_64` and the .NET SDK's
`Lib/um/x64`. Symlinks are skipped, so the lowercase aliases the SDK splat creates aren't read
twice. Old SLTG-format libraries are reported, not read. References into other libraries
(IDispatch from stdole2, ...) are resolved across all the libraries read in the same run.
Vtable offsets are converted to x64 from each library's pointer size (stdole2 in the x64 lib dir
is a win32 library).

What a type library adds when building:

* A `typelib` page per LIBID, listing its types (a LIBID read from several files, like MSMQ's
  three versions, is one page listing each file and version).
* Header types with the same GUID are annotated rather than duplicated. Vtable rows get
  parameter names and attributes (`[out, retval]`), member IDs, and help strings. Rows are
  matched by offset and case-insensitive name, because a library can carry an older version of
  an interface (stdole2's IFont) or spell a name differently (`get_url`). The DISPID column
  shows only on IDispatch-derived interfaces. Dispinterfaces get a dispatch member table.
  Coclasses get their interface list with `[default]`/`[source]`, and interfaces get the
  coclasses that implement them. A library name that differs from the header's (stdole's
  `Font` is ocidl.h's `IFontDisp`) becomes an alias.
* Types found only in a type library (Rdcentraldb, workspace, ICorSvc*, enums, ...) become
  entities. Their vtable is the base's vtable plus their own methods. As with headers, only
  types with a GUID get a page.

### `win-extract`

Lays out a Windows build by component (the unit Windows servicing installs) instead of by
installed path, covering every edition in `install.wim` and the language-neutral Features on
Demand from a Languages and Optional Features ISO:

* `manifests/<component>.manifest`: component manifests. They list each file with its
  destination path and every registry key the component writes, which is where COM
  registrations (`Interface\{IID}\ProxyStubClsid32`, `CLSID\...\InprocServer32`, `TypeLib`) live.
  This includes features the image stages but doesn't enable.
* `components/<component>/`: payload files. By default only PE files, type libraries and
  `.winmd` are kept (`--all-files` keeps everything). The `r/`/`f/` delta subdirectories are skipped.
* `packages/*.mum`: package manifests, from the image's `servicing/Packages` and the FOD cabs.
* `index.json`: the editions, and for each component and package, which editions and FOD cabs carry it.

Files are read straight from the WIM with wimlib. A path present in several editions is the same
resource and is extracted once. Most manifests are DCM-compressed: `DCM\x01` followed by a PA30
delta against a dictionary in `wcp.dll` (resource type 0x266, id 1). `tools/dcmdec.c` is built with
mingw and decodes them in place under Wine (prefix `vendor/tools/wineprefix`). It uses
`wcp.dll` and `UpdateCompression.dll` from the image's newest servicing stack.

### `win-reg`

Reads COM and WinRT registrations from the corpus's component manifests and writes them to
`out/winreg.json`. Only the newest version of each component (name, arch, language) counts.

* **Registrations read:** the Classes keys `CLSID`, `Interface`, `TypeLib` and `AppID`, under
  `HKEY_CLASSES_ROOT` or `HKLM\SOFTWARE\Classes`, plus the WinRT `ActivatableClassId` and `Server`
  keys.
* **32-bit view:** registrations from wow64/x86 components, or under `WOW6432Node`, are the
  32-bit view. Paths in them resolve to SysWOW64 / `(x86)` folders.
* **Variables:** `$(runtime.*)` variables become the usual `%SystemRoot%`-style paths.
* **Server files:** server and type library paths map to the components that ship a file there
  (`files`).
* **Features:** each component is labelled with the optional features (`<selectable>` package
  updates) or capabilities (Features on Demand) that contain it, by walking package → update →
  package/component → deployment dependencies.
  * A component also reachable without going through a feature counts as base.
  * Rollup and language packs are ignored for this, because they restate everything.
  * A component in more than three features gets their lowest common parent feature instead
    (IIS's shared bits → "Internet Information Services").

What `build` does with it:

* Interfaces, coclasses and type libraries with the same GUID get a **Registry** table. It has
  one row per distinct registration, with its 64/32-bit views, values, and component, plus
  features and editions when not in every edition.
* WinRT runtime classes get an **Activation** table, matched by name.
* GUIDs in rows (proxy/stub CLSIDs, type libraries, AppIDs) link to their pages and show the
  target's name.
* A proxy/stub class lists the interfaces it serves (first 500).
* ProgIDs become search aliases.
* Registered objects with no other source become entities named after their registry default
  value, with `appid` as a new kind. A class named like the interface sharing its GUID becomes
  "`<name>` proxy/stub", or "`<name>` class" if it isn't a proxy/stub.
* The WOW64 capability isn't shown as a feature, since the 32-bit view implies it.

### `win-proxy`

Finds the MIDL proxy/stub tables in the corpus's x64 binaries (dedicated `*PS.dll`s and proxies
merged into servers) and writes them to `out/proxy.json`.

* **Tables:** a `ProxyFileInfo` per IDL file is found by shape: parallel null-terminated lists of
  proxy and stub vtables whose headers name the same IID. Windows' own proxies drop the names
  list and the IID lookup routine, and reduce the stub buffer vtables to a sentinel.
* **Per interface:** the IID and method count (stub header), the base interface when the proxy
  delegates to another DLL's (`pDelegatedIIDs`) or when its procedures are a prefix of another
  interface's in the same file, and the `[async_uuid]` counterpart.
* **Procedures:** the `-Oicf` format strings give each parameter's direction and NDR type.
  * Types are structural (a struct is its member layout), except interface pointers (by IID),
    GUIDs, system handles, and user-marshal types (named after their `<Type>_UserSize`
    routine, found through imports, delay-load imports, ordinals in the corpus's own DLLs,
    or PDB symbols).
* **PDB symbols:** the public symbols of each binary's PDB come from the Microsoft symbol
  server.
  * Each PDB is reduced to its publics (`vendor/symbols/<pdb>/<GUID><age>/publics.gz`) and
    deleted. `--offline` uses only the cache.
  * The publics give the interface names (`_IFooStubVtbl`, `IID_IFoo`), the IDL file
    (`<idl>_ProxyFileInfo`), and the names of `[call_as]` methods (the `IFoo_Bar_Proxy` local
    proxies in a filled-in proxy vtable).
* **Method names from vftables:** every binary holding a proxied interface's IID has its PDB
  publics read for vftables named for the interface (`??_7CFoo@@6BIFoo@@@`). Each slot is
  named after the function in it (`?Bar@CFoo@@...`), and its demangled parameter types are
  kept.
  * A vftable counts only if its IID is in the binary and slots 0–2 are QueryInterface, AddRef
    and Release.
  * A function that sits in several slots was folded with others, so it doesn't vote.
  * A slot's C++ signature must fit its NDR procedure: the same parameter count, and the same
    pointer depth where the wire type is a scalar.
  * COM maps and emulated QueryInterfaces add votes. They say which interfaces sit at each
    vftable's offset (see `win-impl`, `win-qi`), which also covers primary vftables (`??_7CComObject<CFoo>@@6B@`) and vftables
    named for template bases (`IDispatchImpl<IFoo,…>`). Each vftable votes once per interface.
  * A name needs over two thirds of the votes of all vftables for the interface.
  * On interfaces that SDK headers also describe, 48,638 of 48,647 names chosen this way match
    the headers, and 18,818 of 18,822 match WinRT metadata. The misses are mostly implementation-side wrappers (IMFTransform slots
    implemented by `MFTProcessOutput`, ...).

What `build` does with it:

* Every proxied interface gets a **Proxy/stub** table: file, IDL file, method count, component.
* An interface no header, metadata or type library describes gets a vtable from its proxy. Its
  base's rows come first (IUnknown's when the base is unknown), then one row per method, in
  one of two forms:
  * Named from a vftable: the implementation's C++ types, with NDR directions.
  * Otherwise: unnamed, with NDR types and directions.
* A registry-only interface with a placeholder name takes the PDB's name; other differing names
  become aliases.

### `win-symbols`

Fetches the PDB public symbols of every x64 binary in the corpus into `vendor/symbols` (see
`win-proxy`; `win-proxy` only fetches PDBs of binaries that hold a proxied IID). About 5,800
PDBs; the cache keeps only their publics (under 300 MB).

### `win-impl`

Reads ATL classes out of the x64 binaries whose PDB publics are cached, into `out/impl.json`.

* **COM maps:** `BEGIN_COM_MAP` makes the static `_ATL_INTMAP_ENTRY` array that
  `AtlInternalQueryInterface` walks. PDBs name it
  (`?_entries@?1??_GetEntries@CFoo@@...`), so it is read straight from the image: IID,
  offset into the object, and kind (plain entry, aggregate, blind aggregate, tear-off, cached
  tear-off, `COM_INTERFACE_ENTRY_FUNC` handler, break, no interface). Chained maps
  (`COM_INTERFACE_ENTRY_CHAIN`) are expanded with their offsets rebased. A map whose rows don't
  look like a map (IID pointers outside data, functions outside code) is dropped.
* **CLSIDs:** `OBJECT_ENTRY_AUTO`'s `__objMap_CFoo` starts with a pointer to the CLSID.
* **Method implementations:** ATL classes are `ATL_NO_VTABLE`, so the vftables are those of
  `CComObject<CFoo>` (or another ATL wrapper whose layout is the class's: not
  `CComPolyObject`), keyed by decorated scope.
  * Slot 0's QueryInterface adjustor thunk (`adjustor{32}`, decorated `WCA@`; only the
    owner's own QueryInterface counts) gives each vftable's subobject offset. That offset is
    relative to the first base declaring QueryInterface, which isn't at 0 when a class
    derives from something else first (`CAxHostWindow` from `CWindowImpl`). The shift that
    lines up more COM map offsets with vftables (0, or lowest map offset minus lowest
    vftable offset) is applied.
  * A vftable pairs with the COM map entries at its offset. Where several vftables claim
    one offset, the one named for an interface there wins, else the primary one at 0.
  * A vftable ends at the next public symbol, at the first slot that isn't a code pointer,
    at a slot holding another QueryInterface, or at a deleting destructor past slot 3. A
    destructor at slot 3 is the interface's own: some interfaces are C++ abstract classes.
  * Each slot is named after its function. A function in several slots of one vftable was
    folded, so it is shown as unknown.
  * On interfaces with SDK vtables, 22,045 of 22,073 named implementing functions have the
    slot's method name. The rest are folded functions that kept one other name.

What `build` does with it:

* A coclass whose CLSID an object map names gets an **ATL implementation** section: the C++
  class, binary and component, and its COM map, with the functions implementing each
  interface's methods. Classes with a CLSID no other source knows become coclass entities.
* Interfaces get an **Implementations** table: the classes whose COM map or QueryInterface
  (see `win-qi`) answers them (first 300).
* Interfaces without a vtable from any other source get one
  from their implementing vftables.
  * Classes are used only if every interface of known length in their map pairs with a
    vftable at least that long.
  * The method count is the shortest implementing vftable. It is shown as likely exact when
    some class has the interface alone at a non-zero offset: only the primary vftable carries
    a class's own virtual functions. Otherwise it is an upper bound.
  * On interfaces of known length, likely-exact counts are right 6,316 times in 6,405;
    upper bounds are exact 5,716 times in 6,682.
  * The base is the longest known interface listed at the same offset. Methods are named
    when two thirds of the implementing functions agree, with C++ types from their
    decorated names.
* IIDs only implementations know become interfaces of their own, named as `win-names`
  describes, else `IID {…}`.

### `win-qi`

Finds what every other QueryInterface answers (inline comparisons, WRL, C++/WinRT, C++/CX,
`QISearch` tables, home-grown tables) by running it. `src/emu.rs` is the engine, `src/qi.rs`
works out the classes; the whole corpus takes about a minute.

* **Classes:** the unit is a class's vftables (`??_7CFoo@@6BIFoo@@@`) whose slot 0 is a COM
  QueryInterface. Each slot 0 is run until it reaches the function they share; `this` there
  gives each subobject's offset. The vftables are then placed on a made-up object, so the
  query's own virtual calls resolve.
* **Search:** the interpreter tracks the IID's 16 bytes through registers, memory and flags.
  Each comparison of IID bytes (with an immediate, a dword of a split constant, a 16-byte
  constant, a table row, in SSE or `memcmp`) tells which value would have matched, and the
  function runs again with those bytes filled in. No list of candidate IIDs is needed. An
  IID that comes back with `*ppv` inside the object is an interface at that offset; one
  that comes back with another object is a tear-off or aggregate.
* **What the image doesn't determine** (fields, other objects, results of imports, writable
  data) is opaque, and branches on it are tried both ways. Helpers that get neither the IID
  nor `ppv` are run but not searched: if what they saw was opaque, so is their result.
* `QISearch` and atl.dll's `AtlInternalQueryInterface` are modelled; other tables need
  nothing special.
* **Split implementations:** an aggregatable class's public QueryInterface only asks its
  controlling unknown. Its inner one is found in another vftable (`CUnknown`,
  `ctl::ComObject`) or another virtual function (`v_InternalQueryInterface`,
  `PrivateQueryInterface`).

How complete the search was is recorded per class (`--raw <file>` writes all of it):

* `gaps`: what could not be followed, such as an IID compared with one only known at run
  time, handed to an unknown function, or only ever leading to a crash. `open`: branches on opaque values only seen going
  one way. `states_cut`: an IID was not retried in every opaque state. 93% of complete
  classes have none of these. About half the rest are in dxcapturereplay.dll, which keeps its
  interfaces in a run-time map.
* `ran` / `total`: instructions run in the functions that handle the IID (96%).
* Vftables named for an interface that no IID reaches. 94% are reached; the rest are mostly
  not exposed (`INonDelegatingUnknown`, bases of aggregated XAML objects).

Checks: against ATL COM maps, 16,159 entries match, 27 are missed, 11 have another offset and
32 could not be placed. Against [angr](https://angr.io) with a fully symbolic IID, on
84 sampled classes: 319 answers agree, no offset differs, and the one IID only angr found was
a bug here, since fixed. angr does not finish on the classes with gaps, so it can't settle
those.

`--file <dll> --class <text>` prints the classes whose vftable symbols contain the text.

Classes that are only bases of others (C++/WinRT's `produce<…>`, ...) are left out, as are
WRL and C++/WinRT templates when a named class in the file answers the same.

### `win-names`

Names IIDs that no header, metadata, type library or registration names, from what symbols
say near them. `src/msname.rs` parses decorated names into scopes and template arguments;
`src/names.rs` collects names and decides. Evidence:

* **The IID's own symbol:** `IID_IFoo`, C++/WinRT's `guid_v<Ns::IFoo>`.
* **Template functions** whose code refers to one IID: `ComPtr<IBar>::As<IFoo>`,
  `MakeAndInitialize<CFoo, IFoo>`, `get_activation_factory<…>`, ... These also name IIDs that
  are only asked for, never answered.
* **Vftables:** when a class answers one unknown IID with a vftable's address, what the
  vftable is for. WRL's say the most: `ImplementsHelper<flags, 1, IFoo, IBar, FtmBase>` is at
  IFoo's address, `ChainInterfaces<IFoo2, IFoo>` gives the IIDs there in the order the code
  compares them. C++/CX names its boxes, delegates and per-class interfaces
  (`__IFooPublicNonVirtuals`) the same way. IIDs named in one round leave fewer unknown ones
  for the next.
* **XAML classes** answer a private IID with the object itself. The only unknown IID that
  a class and all its descendants answer is the class's (72 right, 1 wrong where another
  pattern names it).

Which template argument is the interface is not written down. Each place a name may come from is
a pattern (`Microsoft::WRL::ComPtr::As#3.0`: argument 0 of the name's fourth part), and `build`
scores every pattern on the IIDs whose names are known from elsewhere. Only those right at least
5 times and 95% of the time are used, and over half the votes must agree. A WinRT generic's name
goes to one IID only, since such IIDs are computed from the name, unless the IIDs' own symbols
share it (WinUI 2 and 3 have different types of the same name).

Check: hiding half the known names, learning from the other half and naming the hidden ones gives
13,431 right and 88 different; without the IIDs' own symbols, 9,937 and 46. Many of the
differences are variants (`IADOField` / `ADOField`).

The interface's page says which pattern named it.

## Site data (`out/site/data`, all `*.json.gz` except `meta.json`)

| Path | Contents |
|---|---|
| `meta.json` | counts, `batch_starts`, `catalog_chunk` |
| `e/<n>` | entity batches (~256 KiB uncompressed); entity `id` is in batch *n* where `batch_starts[n] <= id` |
| `c/<n>` | name catalog `[name, kind, url]`, ordered by (length, name); `catalog_chunk` rows per file |
| `t/<hex>` | trigram → delta-encoded name ids; file = hex of the trigram's first two UTF-8 chars |
| `g/<xx>` | GUID → entity ids; `xx` = first two hex digits of the GUID string |
| `n/<xx>` | lowercase exact name/alias → entity ids (backs `/winrt/` and short queries); `xx` = FNV-1a(name) & 0xff |

The client (`web/app.js`) decompresses with `DecompressionStream('gzip')`, so assets are served
as-is.

Routes:

* `/g/<guid>`: the canonical page for anything with a GUID. When several entities share a GUID
  (e.g. a property-key format ID), all of them are shown.
* `/winrt/<name>`: WinRT types without a GUID (runtime classes are identified by name). A WinRT
  type that has a GUID redirects to `/g/`.
* `/?q=`: search. Method hits link to `/g/<guid>#m-<Method>`.

Entity ids are internal to a build and never appear in URLs. GUID-less non-WinRT types (plain C++
classes, IID-less interfaces) get no page; their methods appear in derived interfaces' vtables.
Catalog rows are `[name, kind, url]`, and each entity's `links` maps referenced names to URLs.

## Deploy

`wrangler deploy` with `wrangler.toml`: the worker serves the HTML shell for page routes and
passes `/data/*` and `/static/*` through to the assets binding.
