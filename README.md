# commie

Searchable database of Windows COM/WinRT interfaces (methods, vtable offsets), classes,
registrations and GUIDs, published as compressed static assets plus a small Cloudflare Worker that renders pages from them.

AI disclosure: I asked Claude to write this over a handful of 5-hour windows on the Pro plan.

It is built in four stages. Each is a crate, reads only what the one before wrote, and can be rerun
on its own:

| Stage | Crate | Command | Writes |
|---|---|---|---|
| Asset management | `crates/assets` | `commie assets ...` | `vendor/` |
| Fact discovery | `crates/facts` | `commie facts [strategy...]` | `out/facts/<strategy>.json` |
| Merging | `crates/merge` | `commie merge` | `out/catalog.json` |
| Site building | `crates/site` | `commie site` | `out/site/` |

`crates/core` has what all of them need (GUIDs, decorated names, JSON files), `crates/emu` the x64 interpreter
that two strategies run code with, `crates/cli` the command.

```sh
cargo build --release; alias commie=target/release/commie

commie assets sdk --accept-license              # Windows SDK, CRT, ATL, WinRT metadata, .NET Framework SDK, WDK
commie assets windows --iso Windows11.iso --lof LOF.iso --build 26300
commie assets symbols --build 26300

commie facts                                    # every strategy, about 3 minutes
commie merge                                    # about 20 seconds
commie site --url https://com.mirainu.co        # about 10 seconds; the URL is where it will be published

node crates/site/dev.mjs out/site 8787 [host]   # local preview (runs the worker)
```

`--vendor`, `--out` and `--build` (default 26300) choose other places. Requires `xwin`, `clang-cl`,
`lld-link` and `clang++` with clang/LLVM development headers (`clang-devel`, `llvm-devel`); for
`assets windows` also `7z`, `wine`, `x86_64-w64-mingw32-gcc` and wimlib, built locally (no root needed):

```sh
curl -LO https://wimlib.net/downloads/wimlib-1.14.4.tar.gz && tar xzf wimlib-1.14.4.tar.gz
(cd wimlib-1.14.4 && ./configure --prefix=$PWD/../vendor/tools --without-fuse --without-ntfs-3g && make -j && make install)
```

## Assets

### `assets sdk`

Runs `xwin` (download, unpack, splat) into `vendor/sysroot`, then fetches packages of the same Visual
Studio manifest that xwin doesn't unpack: WinRT `.winmd` files (`vendor/winmd`) and the .NET Framework
SDK (`vendor/netfx`: cor.h, metahost.h, corprof.h, type libraries). Then the Windows Driver Kit's headers
(`vendor/wdk`), from NuGet's `Microsoft.Windows.WDK.x64`: its newest release for the SDK's version, checked against
NuGet's SHA-512. The WDK's headers name files in another case than they have (`<WinUsb.h>`), so each such spelling
is linked to its file, next to the header that asks. `--extras-only` does all but xwin.

### `assets windows`

Lays out a Windows build by component (the unit Windows servicing installs) instead of by
installed path, covering every edition in `install.wim` and the language-neutral Features on
Demand from a Languages and Optional Features ISO:

* `manifests/<component>.manifest`: component manifests. They list each file with its
  destination path and every registry key the component writes, which is where COM
  registrations (`Interface\{IID}\ProxyStubClsid32`, `CLSID\...\InprocServer32`, `TypeLib`) live.
  This includes features the image stages but doesn't enable.
* `components/<component>/`: payload files. By default only PE files, type libraries and
  `.winmd` are kept (`--all-files` keeps everything). The `r/`, `f/` and `n/` delta
  subdirectories are skipped; others hold files like any other (`Amd64\UNIDRV.DLL`).
* `packages/*.mum`: package manifests, from the image's `servicing/Packages` and the FOD cabs.
* `index.json`: the editions, and for each component and package, which editions and FOD cabs carry it.

Files are read straight from the WIM with wimlib. A path present in several editions is the same
resource and is extracted once. Most manifests are DCM-compressed: `DCM\x01` followed by a PA30
delta against a dictionary in `wcp.dll` (resource type 0x266, id 1). `crates/assets/tools/dcmdec.c` is built with
mingw and decodes them in place under Wine (prefix `vendor/tools/wineprefix`). It uses
`wcp.dll` and `UpdateCompression.dll` from the image's newest servicing stack.

Payload files of optional features may be compressed too: `DCS\x01` and blocks of LZMS, which wimlib
decompresses (`dcs.rs`). Each is replaced only if it then has the SHA-256 in its component's manifest.
`--decode-only` does just that, for a build that is already extracted.

Every extraction ends with `commie assets check`, which compares all files with the manifests: each must have its
hash, and a component must have all of its files. Components without any are only counted, because images keep
manifests of what updates removed (17 components, 97 files in build 26300). `--fill`, with the same ISOs, adds
what an earlier extraction left out.

### `assets symbols`

Fetches the PDB of every x64 binary of the build from Microsoft's symbol server, and keeps only its
public symbols (`vendor/symbols/<pdb>/<GUID><age>/publics.gz`, about 340 MB for about 6,400 PDBs).

## Facts

A strategy reads assets and writes one document, in the terms of what it read. Strategies don't use
each other's results (a test checks), don't judge what they find, and don't fill in what they didn't
see. What can make a fact misleading is recorded with it: every symbol of a folded function, where a
search was cut short.

Strategies over Windows look at the newest version of each component (name, architecture, language).
Files are named by component id and installed path.

### `headers`

For every top-level header in the SDK's `um/`, `shared/` and `winrt/`, ATL's `atl*.h` (as `atl/…`)
and the .NET Framework SDK's `Include/um` (as `netfx/…`, skipped if not fetched), a translation unit
`#define INITGUID` + `<windows.h>` + the header is compiled once with
`clang-cl /Z7 -fno-eliminate-unused-debug-types` and linked with `lld-link /debug` into a DLL/PDB:

* the **PDB** gives classes with vtables (`LF_ONEMETHOD`/`LF_METHODLIST` introducing-virtual
  entries; x64 offsets, x86 is `offset / 2`) and each one's defining header (`LF_UDT_SRC_LINE`);
* the **DLL** gives the values of `DEFINE_GUID` / `DEFINE_PROPERTYKEY` constants, read at each
  data symbol's section:offset;
* the **`commie-uuids` clang plugin** (`crates/facts/plugin/commie_uuids.cpp`, built against the installed
  clang at the start of each run) lists every record declared with `__declspec(uuid(…))`: IIDs,
  coclasses (`class DECLSPEC_UUID(…) X;`, kept as `coclass`) and ksmedia-style named GUIDs
  (`DEFINE_GUIDSTRUCT`, a uuid'd `struct`, kept as `guid`). It runs alongside code generation and
  prints names the way clang's CodeView emitter does, so they match the PDB.

The ~360 WinRT namespace headers (`winrt/Windows.*.h`) are compiled as **one batch**: each pulls in
~100 other namespace headers, so one at a time they cost thousands of CPU-seconds; together, ~20 s.
A batch that fails is split in half until every part compiles (`--no-batch` disables it).

Headers that don't compile with the plain prelude are retried with others, in order: without
`INITGUID` (GUID redefinitions); with common prerequisites (winsock2, ole2, richedit, ks/ksmedia, d3d9, lm, …);
plus ATL (`atlbase.h`/`atlcom.h`); plus `cor.h`. Alternatives are probed syntax-only (`/Zs`).
What only a few headers need (`mfreadwrite.h` wants `mfidl.h` first) is listed in `prerequisites.rs` and goes
between the prelude and the header. The WDK's user-mode headers are compiled too, after the SDK's on the include path:
its `um/` (as `wdk/um/…`: sensor, portable device and SideShow class extensions) and UMDF 1 (as `wdk/umdf/…`:
`wudfddi.h`, `wudfusb.h`). 2,150 of 2,254 headers compile; those that don't are for kernel mode or C,
helpers for implementing something, or lack files, and nearly all declare no interfaces.
`status.json` records which prelude worked (tried first next run) and, for failures, a hash of the
header and preludes: an unchanged failure only retries the plain prelude. Failures are listed in
`status.json`; per-unit times and a phase breakdown in `timings.json`.

The preludes are precompiled (`/Yc`, with `-fpch-debuginfo` so the PCH object, linked into every DLL,
carries their debug types). Headers inside a prelude's own include closure compile against the inline
prelude instead: against the PCH their TU would be empty. Thread-safe statics are disabled
(`/Zc:threadSafeInit-`): their TLS references can't be linked without a CRT.

Options: `--filter <substr>` and `--sample N` (both write `headers.partial.json`), `--keep` (work
files), `--no-pch`, `--no-batch`. `status.json` and `timings.json` are in `out/work/headers/`.

The document has each type once, as its defining header declares it: (IID, name) identifies a type with
an IID, the name any other, and WinRT `ABI::` types. Unrelated interfaces that share a name
(`IResourceManager` in strmif.h and TxDtc.h) are all there. Bases are recorded with the IID they have in that
compilation (`base_guids`). `aw_macros` lists the names that headers `#define` to `...A`/`...W`.

### `kernel-headers`

The WDK's `km/` and `shared/` (as `wdk/km/…`, `wdk/shared/…`), compiled the same way but as drivers are: `/kernel`,
the WDK's kernel CRT, and `ntddk.h` (or `ntifs.h`) instead of `windows.h`. This is PortCls (`IResourceList`, `IPort`,
the miniports), DirectMusic's and DRM's kernel interfaces, KS's kernel COM and `stdunk.h`'s `CUnknown`. They are
declared without uuids: their IIDs are `IID_` constants (DirectMusic's are `DEFINE_GUIDSTRUCT`s). It is a document of its own, `kernel-headers.json`, because
`km/punknown.h` declares an `IUnknown` and `IID_IUnknown` of its own (with `0xc0` two bytes late), which are
another interface of the same names. 145 of 235 headers compile, and all 7 that declare interfaces in kernel mode.

### `winmd`

The SDK's `UnionMetadata/Windows.winmd` and the 222 `.winmd` files that Windows' components install (Windows App SDK,
WinUI 2, `WindowsUdk`, the shell's apps): interfaces and delegates (IID, slots, parameter names), runtime classes
(default, static and factory interfaces), and what enums and structs are made of. File by file, because unrelated ones declare types of the same names.

### `typelibs`

MSFT-format type libraries of the Windows SDK, the .NET Framework SDK and every file of the Windows build, 64- and
32-bit: `.tlb`/`.olb` files and `TYPELIB` resources in PE files. Identical ones are read once (757 of 841).
References into other libraries are resolved across all that are read, by LIBID, version and bitness, because each
of those can number its types differently.
Vtable offsets are converted to x64 from each library's pointer size. Old SLTG-format libraries (three) are
reported, not read.

### `components`

Which components a build has, the files each installs, and the editions, Features on Demand, optional
features and capabilities that carry it, by walking package → update → package/component → deployment
dependencies. Rollups and language packs are ignored for this, because they restate everything.

### `registry`

Every key the components write under the Classes roots (`CLSID`, `Interface`, `TypeLib`, `AppID`, ProgIDs, file
types, ...), WinRT's activation keys (`WindowsRuntime\ActivatableClassId`, `Server`, `CLSID`, ...) and OLE's
settings, with all values. Verbatim: `$(runtime.*)` variables aren't expanded.

### `proxies`

MIDL proxy/stub tables in x64 binaries (dedicated `*PS.dll`s and proxies merged into servers).

* **Tables:** a `ProxyFileInfo` per IDL file is found by shape: parallel null-terminated lists of
  proxy and stub vtables whose headers name the same IID. Windows' own proxies drop the names
  list and the IID lookup routine, and reduce the stub buffer vtables to a sentinel.
* **Per interface:** IID, method count, MIDL's C name, the delegated base (`pDelegatedIIDs`), the
  `[async_uuid]` counterpart, the IDL file, and the names of `[call_as]` methods.
* **Procedures:** the `-Oicf` format strings give each parameter's direction and NDR type. Types are
  structural (a struct is its member layout), except interface pointers (by IID), GUIDs, system
  handles, and user-marshal types (named after their `<Type>_UserSize` routine).

### `atl`

`BEGIN_COM_MAP` arrays, which PDBs name (`?_entries@?1??_GetEntries@CFoo@@...`), entry by entry: IID,
offset, and kind (plain, aggregate, tear-off, chained map, handler, ...). `__objMap_CFoo` gives CLSIDs.

### `queryinterface`

What every QueryInterface answers (inline comparisons, WRL, C++/WinRT, C++/CX, `QISearch` tables,
home-grown tables), by running it. `crates/emu` is the engine, `queryinterface.rs` works out the classes.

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

* **Inherited from another DLL:** WMI's `CUnk` and `CUnkInternal` (wbemcomn.dll) ask the class's own `GetInterface`,
  which is modelled. Others answer a fixed list: DirectUI's providers and accessible objects (dui70.dll), `CWbemObject`
  (fastprox.dll) and a few more. For those `inherits` says which, and on what subobject; merge adds the base's answers (`BASES` in
  `classes.rs`).

How complete the search was is recorded per class:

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

`commie qi --file <dll> --class <text>` prints the classes whose vftable symbols contain the text.

### `activation`

What class factories create, by running them (`crates/emu/src/activate.rs`): those of every DLL with a `DllGetClassObject`,
and those that servers (EXEs, and the DLLs of services) give to `CoRegisterClassObject`.

* **Loading:** the static initializers, `DllMain` and MFC's `InitInstance` run first, because object maps and
  factories are often put together there. A function that fails is left, and the rest goes on.
* **CLSIDs:** `DllGetClassObject` is searched like a QueryInterface: what it compares its argument with are
  the CLSIDs it knows, registered or not. Those that manifests register for the DLL are tried too.
* **Creation:** for each, `DllGetClassObject` runs again and then the factory's `CreateInstance`. Allocations
  work, and other DLLs' functions succeed. What isn't determined is tried both ways. The vftables in the object
  that comes back are the result, the likeliest first.
* **Queries:** the first object's QueryInterface is then searched like any other, but with everything the object
  holds in memory, so it is known whom it hands a query to. Constructors and functions called `CFoo_CreateInstance`
  that ran on the way are kept too (`makers`): they name the class.
* **Servers:** the functions that call `CoRegisterClassObject` are run, and those that lead there, up to `main`
  (`server.rs`). Threads, service entry points and callbacks into an apartment run at once. What arrives with a known CLSID
  and an object of the binary's is the factory, with everything in memory then. Proxy/stub factories aren't the binary's.
* A DLL that has a factory for whatever it is asked (`any`) is found out with a made-up CLSID. Only CLSIDs it treats
  differently, or that are registered, are kept.

Of the 5,974 registrations of a CLSID for an x64 DLL (without proxy/stubs), 5,166 give an object. Of the others, some come
from another DLL's function (`others`), some aren't in the DLL at all, and the rest fail for lack of something at run
time. DLLs without symbols work too, if their object map is there once they are loaded: `sapi.dll`'s is, `wmp.dll`'s isn't.
.NET classes aren't covered.

Servers register 388 CLSIDs, and 352 of them give an object. Of the 229 that have a `LocalServer32`, 179 give one in some
binary, and of the 243 that run in a service, 168. Among the rest are binaries without symbols (`searchindexer.exe`),
classes whose registration wasn't found in any binary, and factories that fail for lack of something at run time.

`commie activate --file <binary>` prints a binary's factories, and with `--trace <clsid>` every call on the way to one object.

### `vftables`

Vftables that PDBs name and whose first slot is a QueryInterface: the functions in their slots, and all
symbols of each function.

### `guid-symbols`

GUIDs with a symbol of their own: `IID_IFoo`, `CLSID_Foo`, C++/WinRT's `guid_v<Ns::IFoo>`.

### `references`

The possible GUIDs that template functions' code refers to (`ComPtr<IBar>::As<IFoo>`,
`MakeAndInitialize<CFoo, IFoo>`, ...), by the function's symbol.

## Merge

Decides what each item is, from everything known about it. `catalog.rs` is the result's schema: a tree, in
which an interface has its base and only the methods it adds, every type is there once, and
references are links.

| Source | Trusted for |
|---|---|
| headers, metadata | everything they declare; metadata's projected types and parameter names win. A name in a header means what the same document (SDK and user-mode WDK, or kernel-mode WDK) declares |
| type libraries | parameter names, flags, DISPIDs, help strings, coclasses' interfaces; whole types no header has. Registered names win over theirs if they are the same but qualified (`System.Random`). A library may carry an older version, so its methods must match by slot, name and parameter count |
| proxies | exact method counts, parameter directions, MIDL's interface names, bases they delegate to |
| registry | names where nothing better is known. Nothing else: `NumMethods` and the like are often wrong |
| symbols near a GUID | interface names, by patterns that prove right elsewhere |
| implementing classes | method names and C++ types, by vote; an upper bound on length |

**Metadata** is taken from the SDK first, then from Windows' files. An interface is its IID, whose declaration doesn't
change. Runtime classes have no GUID: two of one name are the same class if they have the same default interface, and then
have what either version has; else they are unrelated (WinUI 2's and 3's `NavigationView`). Names in a file mean what
the same file declares.

**Generic instances** (`generics.rs`): nothing declares most `IVector<Foo>`s, but their methods are the generic
definition's, with the arguments put in. Their IIDs are hashes of the definition's IID and the arguments' type
signatures, so a name can be proven: 15,216 are. Private types aren't in metadata, but an interface's signature is its IID, a
class's is its default interface's, and an enum's is one of two. IIDs whose names aren't proven are searched for among all instances of
all known types, nested ones included; that names 341 that nothing else does. In all, 16,737 instances get
methods this way. Headers, proxies and implementations have names for 15,339 of those methods, and all agree.

**Registrations are kept verbatim**, on the object they are about: an object's keys, its ProgIDs',
its AppID's executables', its WinRT server's. The 64- and 32-bit copies of the same keys are one row.

**IIDs of declared interfaces** come from `__declspec(uuid)`, else from an `IID_IFoo` constant in the headers
(`DEFINE_GUID`, or KS's `DEFINE_GUIDSTRUCT`).
Where a header only declares the constant (`ITextServices`), its value is the one that binaries' symbols
of that name have, if they all agree. If they don't, each IID whose reconstructed vtable fits the declaration
gets it: both of `ITextHost`'s (RichEdit's, and an older one that DirectUI and Explorer still use), but of
the two `IMessage`s only MAPI's, not CDO's. None of them is preferred: a derived interface's base is then the
declaration itself, which has no page.

**Names** have one spelling (`spelling.rs`): WinRT's as in metadata, whether they come as
`ABI::Windows::...`, `__x_ABI_CWindows_...`, `__FIVector_1_HSTRING` or `IVector<HSTRING*>`. Other names become
aliases. IIDs that nothing names get one from symbols (`naming.rs`): each place in a symbol that may name an
interface is a pattern (`Microsoft::WRL::ComPtr::As#3.0`: argument 0 of the name's fourth part), patterns are
scored on the IIDs whose names are known, and only those right at least 5 times and 95% of the time
are used.

**Implementing classes** (`classes.rs`) are put together from COM maps, executed QueryInterfaces and
vftables. A class's interface pairs with the vftable at its offset, if everything the class
answers fits its vftables. COM maps don't list IUnknown; it is added where ATL finds it, at the first entry
(executed QueryInterfaces of the same classes say so 5,918 times, and something else 6 times).

**Classes** are told apart within their file (`ClassId` in `catalog.rs`) by the scope in their decorated name, whichever
symbol shows it: a COM map, a vftable, a constructor, a creating function. Those that only make a class an object
(`CComObject<CFoo>`, `heap_implements<CFoo>`) count as the class. Without symbols it is the CLSID that its class factory
makes it for, and if there is none, the RVA of the main vftable. A vftable by itself doesn't tell, because the linker folds
identical ones: one class in eight shares its.

**CLSIDs** belong to the class whose vftables are in what the class factory made (`activation.rs`), or that ATL's object map
says; both know 967, and agree on 966. The linker folds identical vftables, so a vftable may be named after another class,
often a base. The constructors and creating functions that ran, the object's other vftables and its factory's say which class
it is. A class that wouldn't answer what the object does is ruled out. 6,539 coclasses have a class this way. Coclasses that
nothing else names are called after their class.

An object whose class no other strategy found (C-style vtables, folded or missing symbols) becomes a class with what it
answers. If no symbol names it, it is called after its vftable: `sapi.dll!0xe34f0`.

For CLSIDs whose class was found otherwise, the object and the class, which are searched separately, answer the same
interfaces in 96% of cases. Objects answer less where the class's answer depends on state that a new object doesn't have.

**Undeclared interfaces** are reconstructed (`reconstruct.rs`):

* **Length:** the proxy's count; else the shortest implementing vftable. That is likely exact if some
  class has the interface alone at a non-zero offset (only the primary vftable carries a class's own
  virtual functions), else an upper bound.
* **Base:** the one the proxy delegates to, or the longest interface that most classes have at the same offset;
  IInspectable and IDispatch also by their methods. Interfaces at one offset share a vtable, so the shorter is a prefix of the
  longer. Lengths don't depend on bases, so a second round knows every length, if only as an upper bound
  from vftables, and can take a reconstructed interface as the base (`IBitmapLock` from `IPixelFormat`). Only if
  it refines the first round's base (that one is among its own), and names every slot below its length that the
  interface's own vftables name, the same way. An upper bound may be too long, and then its last slots are named
  after other methods of its implementers (`IDXGIAdapterInternal`'s slot 4); a base with more implementers may
  leave unnamed what these agree on. Where the two always share their vftables, their lengths are the same and
  neither is taken.

  Whether a shorter interface there is a base, or a descendant that a class's own virtual functions make look
  shorter, depends on where its length comes from:
  * **Complete** (headers, metadata, which declare the bases too): its place in the chain is known. The others
    there are its bases, or derive from it.
  * **An upper bound** from its own vftables, below this one's: one of them, shorter than all of this one's,
    doesn't have this one, which every vftable of a descendant would.
  * **A type library's or a proxy's count** says neither. It is taken only if no other incomplete interface
    there is as long, unless a complete one there, from its length to this one's bound, is as long as those (then
    they are its prefixes, or derive from it). A type library gives `IUIAutomation7` 81 slots, and alone it would
    be the base of `IUIAutomation2`, whose only vftable has 82; but `IUIAutomation3` to `6` are there too, as
    long. A count that this one's bound doesn't exceed is a descendant's, and doesn't stand in the way (`IWscAVStatus3` and `4`
    around `IWscAVStatus2`, with `IWscAVStatus`).

  A proxy file doesn't say which interfaces derive from which: one whose procedures begin another's may be its
  base, or only have methods of the same signatures, since MIDL shares a format string between them. In proxies
  that merge many IDL files (`actxprxy.dll`) there are many such: 14 interfaces would be `IFrameWorkItem`'s base. So
  this isn't used. Of the interfaces that headers declare, where only one is longest, it is their base 202 times
  in 242, but 19 times in 53 where it adds one method.
* **Methods** are named when over two thirds of the implementing functions agree. A function in several slots, or
  whose signature doesn't fit the NDR procedure, was folded with another and doesn't vote. Types
  are the implementation's, spelled as headers would; else the wire's. C++/WinRT's
  functions, which take `void*` for every interface, only count where there are no others.

Every merge runs the same inference on interfaces that headers declare, and prints how often it is
right. With build 26300 and SDK 10.0.28000:

| | With a proxy | Implementations only |
|---|---|---|
| Length | 99.96% | 98.77% where likely exact; upper bounds are exact 83.23% of the time |
| Base | 98.76% | 95.50% |
| Method names | 99.97% | 99.83% |
| C++ parameter types | 97.92% | 97.97% |

For the second round, the same is done with the lengths of bases that nothing counts (1,247 interfaces) replaced by
reconstructed ones, as are those of what nothing declares (which may stand in their way), and every slot of the
vtable compared, its bases' included:

| | Base right | Its ancestor | Another | IUnknown or the like | Slots named right | Named wrong | Not named |
|---|---|---|---|---|---|---|---|
| First round | 0 | 6 | 8 | 1,233 | 23,442 | 113 | 3,355 |
| Second round | 302 | 66 | 7 | 872 | 24,281 | 129 | 2,500 |

Without the conditions on names it would take 528 right bases, but name fewer slots right and more wrong than the
first round. Without the one on type libraries' and proxies' counts, 12 bases would be wrong, and 332 slots fewer
named right.

## Site

Flattens vtables, turns relations around (an interface's implementers), puts classes at the same place on one page, and writes the records and
indexes. It decides nothing about the data. Everything under `out/site/data` is `*.json.gz` except `meta.json`:

| Path | Contents |
|---|---|
| `meta.json` | counts, `batch_starts`, `catalog_chunk`, `url` (`--url`) |
| `e/<n>` | item records, then implementations' (~256 KiB uncompressed); record `id` is in batch *n* where `batch_starts[n] <= id` |
| `c/<n>` | name catalog `[name, kind, url]`, ordered by (length, name); `catalog_chunk` rows per file |
| `t/<hex>` | trigram → delta-encoded name ids; file = hex of the trigram's first two UTF-8 chars |
| `i/<xx>` | implementations: `component/version/path` → { last part of the URL, in lowercase: record id }; `xx` = FNV-1a(key) & 0xff |
| `g/<xx>` | GUID → record ids; `xx` = first two hex digits of the GUID string |
| `n/<xx>` | lowercase exact name/alias → record ids (backs `/winrt/` and short queries); `xx` = FNV-1a(name) & 0xff |

Pages are HTML, rendered by the worker (`crates/site/worker`) from `g/`, `n/` or `i/` and `e/`. The worker also
searches (`crates/site/web/search.js`), over `t/` and `c/`, reading the big files one at a time so that a search fits
in a worker's memory. The browser (`crates/site/web/app.js`) asks it as you type. The data files are served as-is
under `/data/` and decompressed with `DecompressionStream('gzip')`, so that `search.js` could also run in the browser
(`SEARCH = 'local'` in `app.js`). `crates/site/web/common.js` is what they share.

Beside `data/` go `robots.txt` and, if `--url` says where the site will be published, `sitemap.xml`: an index of
`sitemap/<n>.xml`, which list every page but implementations' (50,000 each, the protocol's limit). Pages then also have canonical links.

Routes:

* `/g/<guid>`: the canonical page for anything with a GUID. When several items share a GUID
  (e.g. a property-key format ID), all of them are shown. Other spellings (uppercase, braces) redirect to it.
* `/winrt/<name>`: WinRT types without a GUID (runtime classes are identified by name). A WinRT
  type that has a GUID redirects to `/g/`. Unrelated classes of one name are shown together.
* `/impl/<component>/<version>/<path>/<class>`: a class with a QueryInterface, by the component and file it is in;
  with every IID it answers and the offsets. The path is the installed one, with slashes and without `%`:
  `systemroot/system32/combase.dll`. `<class>` is its name (cut, with a hash of its symbol, if it is long or not the
  only one of that spelling), else the CLSID its class factory makes it for, else the RVA of its main vtable. Classes
  whose vtables the linker folded link to each other. These URLs change with the build, and as classes are identified
  better. Interfaces and coclasses link here; search doesn't find them, and they are `noindex` and not in the sitemap.
* `?header=c` or `?header=cpp` on a `/g/` or `/impl/` page: a header (`text/plain`) declaring its interfaces, or
  every interface the class answers, one after another; not WinRT's (`crates/site/worker/headers.js`). The C is
  for Ghidra as much as for compilers: `IFooVtbl`, a struct of `__stdcall` function pointers with every method,
  inherited ones too, and `IFoo`, a struct with only `lpVtbl`. References become pointers, struct tags the SDK's
  typedefs, and a method returning a struct by value takes a pointer to where it goes, as MIDL's C has it. The
  C++ is for MSVC: `__declspec(uuid)` structs of pure virtual methods. Bases that `<windows.h>` doesn't
  declare come first, and repeated names are renamed by slot unless they can be overloads (MSVC lays
  those out in reverse). Both use MIDL's include guards (`__IFoo_INTERFACE_DEFINED__`), so they can be
  used with the SDK's headers. Types C or C++ can't name (templates, NDR's anonymous structs) become
  void pointers, or opaque structs when passed by value, with the original spelling in a comment.
* `/?q=`: search results (the home page under them). Method hits link to `/g/<guid>#m-<Method>`.
* `/search.json?q=`: the same results as JSON, `[{name, kind, url}]`, at most 100.
* Anything else is a 404. For an unknown GUID or name, it shows the results of searching for it.

Record ids are internal to a build and never appear in URLs. GUID-less non-WinRT types (plain C++
classes, IID-less interfaces) get no page; their methods appear in derived interfaces' vtables.

### Publishing

`wrangler deploy -c crates/site/wrangler.toml`, with Wrangler 4.69 or later, publishes to the domain in `routes` there;
`--url` must say the same. The worker renders pages and passes `/data/*`
through to the assets binding; `/static/*`, `robots.txt` and the sitemaps are served without running it.

Its responses are kept by [Workers Cache](https://developers.cloudflare.com/workers/cache/) (`[cache]` in
`wrangler.toml`): 30 days at the edge, an hour in browsers. The cache is per Worker version, so a deployment, which
is also how data changes, starts with an empty one and nothing needs purging. It is not per host, so
responses must not depend on the host: absolute URLs use `--url`.

## License

[WTFPL](LICENSE)
