mod atl;
mod emu;
mod fetch;
mod model;
mod msname;
mod pdbread;
mod names;
mod proxy;
mod qi;
mod sdk;
mod site;
mod site_impl;
mod site_proxy;
mod site_reg;
mod site_tlb;
mod symbols;
mod tlb;
mod vftables;
mod win;
mod winreg;
mod winmd;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "COM interface / GUID database pipeline")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Download and extract WinRT metadata (.winmd) MSIs listed in the xwin VS manifest.
    FetchWinmd {
        /// xwin cache dir (contains dl/*.vsman)
        #[arg(long, default_value = "vendor/xwin-cache")]
        cache: PathBuf,
        #[arg(long, default_value = "vendor/winmd")]
        out: PathBuf,
    },
    /// Fetch .NET Framework SDK headers (cor.h, metahost.h, ...) from the VS manifest.
    FetchNetfx {
        #[arg(long, default_value = "vendor/xwin-cache")]
        cache: PathBuf,
        #[arg(long, default_value = "vendor/netfx")]
        out: PathBuf,
    },
    /// Compile SDK headers and extract vtable types, uuids and GUID constants.
    Sdk {
        #[arg(long, default_value = "vendor/sysroot")]
        sysroot: PathBuf,
        #[arg(long, default_value = "out/sdk")]
        out: PathBuf,
        /// Keep .obj/.pdb/.dll work files.
        #[arg(long)]
        keep: bool,
        /// Only headers whose path contains this (case-insensitive).
        #[arg(long)]
        filter: Option<String>,
        /// Fetched .NET Framework SDK (from fetch-netfx); skipped if absent.
        #[arg(long, default_value = "vendor/netfx")]
        netfx: PathBuf,
        /// Keep only every Nth header (quick timing runs).
        #[arg(long)]
        sample: Option<usize>,
        /// Don't precompile the preludes (slower; for checking PCH doesn't change results).
        #[arg(long)]
        no_pch: bool,
        /// Compile WinRT namespace headers one by one instead of as a batch.
        #[arg(long)]
        no_batch: bool,
    },
    /// Extract WinRT interfaces/classes from a .winmd file.
    Winmd {
        #[arg(long, default_value = "vendor/winmd/Windows Kits/10/UnionMetadata/10.0.28000.0/Windows.winmd")]
        input: PathBuf,
        #[arg(long, default_value = "out/winmd.json")]
        out: PathBuf,
    },
    /// Read type libraries (.tlb/.olb, and TYPELIB resources in .dll/.ocx/.exe) under the inputs.
    Tlb {
        #[arg(default_values = ["vendor/sysroot/sdk/lib/um/x86_64", "vendor/netfx/Program Files/Windows Kits/NETFXSDK/4.8.1/Lib/um/x64"])]
        inputs: Vec<PathBuf>,
        #[arg(long, default_value = "out/tlb.json")]
        out: PathBuf,
    },
    /// Extract every component of an install.wim (all editions) and the
    /// language-neutral Features on Demand of a LOF ISO.
    WinExtract {
        /// Windows installation ISO
        #[arg(long)]
        iso: PathBuf,
        /// Languages and Optional Features ISO
        #[arg(long)]
        lof: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "vendor/tools")]
        tools: PathBuf,
        /// Keep every payload file, not just PE/typelib/winmd
        #[arg(long)]
        all_files: bool,
    },
    /// Read COM/WinRT registrations out of a win-extract corpus
    WinReg {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "out/winreg.json")]
        out: PathBuf,
    },
    /// Find MIDL proxy/stub tables in the corpus's x64 binaries
    WinProxy {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "out/proxy.json")]
        out: PathBuf,
        /// Cache of PDB public symbols (fetched from the Microsoft symbol server)
        #[arg(long, default_value = "vendor/symbols")]
        symbols: PathBuf,
        /// Use cached symbols only
        #[arg(long)]
        offline: bool,
    },
    /// Cache the PDB public symbols of every x64 binary in the corpus
    WinSymbols {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "vendor/symbols")]
        symbols: PathBuf,
    },
    /// Read ATL classes (COM maps, CLSIDs, vftables) from the corpus's x64 binaries
    WinImpl {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "out/impl.json")]
        out: PathBuf,
        /// PDB publics cache (filled by win-symbols / win-proxy)
        #[arg(long, default_value = "vendor/symbols")]
        symbols: PathBuf,
    },
    /// Run the QueryInterface implementations of the corpus's x64 binaries to see what they answer
    WinQi {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "out/qi.json")]
        out: PathBuf,
        #[arg(long, default_value = "vendor/symbols")]
        symbols: PathBuf,
        /// Only binaries whose path ends with this
        #[arg(long)]
        file: Option<String>,
        /// Print the classes whose vftable symbol contains this instead of writing `out`
        #[arg(long)]
        class: Option<String>,
        /// Also write every class's raw search results here
        #[arg(long)]
        raw: Option<PathBuf>,
    },
    /// Collect what template functions' symbols say about IIDs' names (needs win-qi, win-impl)
    WinNames {
        #[arg(long, default_value = "vendor/windows/26300")]
        corpus: PathBuf,
        #[arg(long, default_value = "out/names.json")]
        out: PathBuf,
        #[arg(long, default_value = "vendor/symbols")]
        symbols: PathBuf,
        #[arg(long = "impl", default_value = "out/impl.json")]
        implementations: PathBuf,
        #[arg(long = "qi", default_value = "out/qi.json")]
        queries: PathBuf,
    },
    /// Merge extractor outputs and write compressed site data.
    Build {
        #[arg(long, default_value = "out/sdk/sdk.json")]
        sdk: PathBuf,
        #[arg(long, default_value = "out/winmd.json")]
        winmd: PathBuf,
        #[arg(long, default_value = "out/tlb.json")]
        tlb: PathBuf,
        #[arg(long, default_value = "out/winreg.json")]
        winreg: PathBuf,
        #[arg(long, default_value = "out/proxy.json")]
        proxy: PathBuf,
        #[arg(long = "impl", default_value = "out/impl.json")]
        implementations: PathBuf,
        /// Other QueryInterface implementations (win-qi)
        #[arg(long = "qi", default_value = "out/qi.json")]
        queries: PathBuf,
        /// Evidence for IIDs' names (win-names)
        #[arg(long, default_value = "out/names.json")]
        names: PathBuf,
        #[arg(long, default_value = "out/site")]
        out: PathBuf,
        #[arg(long, default_value = "web")]
        web: PathBuf,
        #[arg(long, default_value = "vendor/sysroot/sdk/include")]
        include: PathBuf,
        #[arg(long, default_value = "10.0.28000")]
        sdk_version: String,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::FetchWinmd { cache, out } => fetch::fetch_winmd(&cache, &out),
        Cmd::FetchNetfx { cache, out } => fetch::fetch_netfx(&cache, &out),
        Cmd::Tlb { inputs, out } => tlb::run(&inputs, &out),
        Cmd::WinReg { corpus, out } => winreg::run(&corpus, &out),
        Cmd::WinImpl { corpus, out, symbols } => atl::run(&corpus, &out, &symbols),
        Cmd::WinQi { corpus, out, symbols, file, class, raw } => qi::run(&corpus, &out, &symbols, file.as_deref(), class.as_deref(), raw.as_deref()),
        Cmd::WinNames { corpus, out, symbols, implementations, queries } => names::run(&corpus, &out, &symbols, &[&implementations, &queries]),
        Cmd::WinSymbols { corpus, symbols } => symbols::fetch_all(&corpus, &symbols),
        Cmd::WinProxy { corpus, out, symbols, offline } => proxy::run(&corpus, &out, &symbols, offline),
        Cmd::WinExtract { iso, lof, out, tools, all_files } => win::run_extract(&win::Cfg { iso, lof, out, tools, all_files }),
        Cmd::Winmd { input, out } => {
            let w = winmd::extract(&input)?;
            eprintln!("{} interfaces/delegates, {} classes", w.interfaces.len(), w.classes.len());
            std::fs::create_dir_all(out.parent().unwrap())?;
            std::fs::write(&out, serde_json::to_vec(&w)?)?;
            Ok(())
        }
        Cmd::Build { sdk, winmd, tlb, winreg, proxy, implementations, queries, names, out, web, include, sdk_version } => {
            site::build(&site::Cfg { sdk: &sdk, winmd: &winmd, tlb: &tlb, winreg: &winreg, proxy: &proxy, implementations: &implementations, queries: &queries, names: &names, out: &out, web: &web, include: &include, sdk_version })
        }
        Cmd::Sdk { sysroot, out, keep, filter, netfx, sample, no_pch, no_batch } => {
            let netfx = sdk::find_netfx(&netfx);
            if netfx.is_none() {
                eprintln!("no .NET Framework SDK under vendor/netfx; run fetch-netfx to include it");
            }
            sdk::run(&sdk::Cfg { sysroot, out, keep, filter, netfx, sample, pch: !no_pch, batch: !no_batch })
        }
    }
}
