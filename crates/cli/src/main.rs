//! `commie`: assets -> facts -> merge -> site.
use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use commie_assets::{Binaries, sdk, symbols, windows};
use commie_facts as facts;
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "COM interface / GUID database pipeline")]
struct Cli {
    /// Downloaded and extracted files
    #[arg(long, global = true, default_value = "vendor")]
    vendor: PathBuf,
    /// Everything generated
    #[arg(long, global = true, default_value = "out")]
    out: PathBuf,
    /// Windows build (directory under <vendor>/windows)
    #[arg(long, global = true, default_value = "26300")]
    build: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Get Windows and SDK files
    #[command(subcommand)]
    Assets(Assets),
    /// Run discovery strategies (all, unless some are named) -> <out>/facts/
    Facts {
        #[arg(value_enum)]
        strategies: Vec<Strategy>,
        #[command(flatten)]
        headers: HeaderOpts,
    },
    /// Print what the QueryInterface of some classes answers
    Qi {
        /// Binaries whose installed path ends with this
        #[arg(long)]
        file: String,
        /// Classes whose vftable symbol contains this
        #[arg(long)]
        class: String,
    },
    /// Print what the class factories of some DLLs create
    Activate {
        /// DLLs whose installed path ends with this
        #[arg(long)]
        file: String,
        /// Also print every call and undetermined branch while creating this CLSID
        #[arg(long)]
        trace: Option<String>,
    },
    /// Draw conclusions from the facts -> <out>/catalog.json
    Merge,
    /// Write the site from the catalog -> <out>/site/
    Site {
        /// Where it will be published (https://host), for the sitemap and canonical links
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum Assets {
    /// Windows SDK, CRT, ATL, WinRT metadata, the .NET Framework SDK and the WDK's headers
    Sdk {
        /// Accept the Microsoft SDK license (needed by xwin)
        #[arg(long)]
        accept_license: bool,
        /// Only the packages xwin doesn't unpack (metadata, .NET Framework SDK, WDK)
        #[arg(long)]
        extras_only: bool,
    },
    /// Every component of a Windows ISO's editions, and of a Features on Demand ISO
    Windows {
        /// Windows installation ISO
        #[arg(long, required_unless_present = "decode_only")]
        iso: Option<PathBuf>,
        /// Languages and Optional Features ISO
        #[arg(long)]
        lof: Option<PathBuf>,
        /// Keep every payload file, not just PE/typelib/winmd
        #[arg(long)]
        all_files: bool,
        /// Add what an earlier extraction of the same ISOs left out
        #[arg(long)]
        fill: bool,
        /// Only decompress the payload files of a build that is already extracted
        #[arg(long, conflicts_with_all = ["iso", "lof", "all_files", "fill"])]
        decode_only: bool,
    },
    /// Compare the extracted files with what the components' manifests say
    Check {
        /// The build was extracted with --all-files
        #[arg(long)]
        all_files: bool,
    },
    /// Public symbols of the build's x64 binaries, from Microsoft's symbol server
    Symbols,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Strategy {
    Headers,
    KernelHeaders,
    Winmd,
    Typelibs,
    Components,
    Registry,
    Proxies,
    Atl,
    Queryinterface,
    Activation,
    Vftables,
    GuidSymbols,
    References,
}

#[derive(Args)]
#[command(next_help_heading = "Headers")]
struct HeaderOpts {
    #[arg(long, default_value = "10.0.28000")]
    sdk_version: String,
    /// Keep .obj/.pdb/.dll work files
    #[arg(long)]
    keep: bool,
    /// Only headers whose path contains this (writes *headers.partial.json)
    #[arg(long)]
    filter: Option<String>,
    /// Only every Nth header, for timing (writes *headers.partial.json)
    #[arg(long)]
    sample: Option<usize>,
    /// Don't precompile the preludes
    #[arg(long)]
    no_pch: bool,
    /// Compile WinRT namespace headers one by one instead of as a batch
    #[arg(long)]
    no_batch: bool,
}

impl Cli {
    fn corpus(&self) -> PathBuf {
        self.vendor.join("windows").join(&self.build)
    }
    /// The Windows build, for strategies that can do without.
    fn extracted(&self) -> Option<PathBuf> {
        let c = self.corpus();
        if !c.exists() {
            eprintln!("no Windows build; `commie assets windows` extracts one");
        }
        Some(c).filter(|c| c.exists())
    }
    fn facts(&self) -> PathBuf {
        self.out.join("facts")
    }
    fn catalog(&self) -> PathBuf {
        self.out.join("catalog.json")
    }
    fn binaries(&self) -> Result<Binaries> {
        Binaries::open(&self.corpus(), &self.vendor.join("symbols"))
    }

    fn assets(&self, a: &Assets) -> Result<()> {
        let v = &self.vendor;
        match a {
            Assets::Sdk { accept_license, extras_only } => {
                let cache = v.join("xwin-cache");
                if !extras_only {
                    ensure!(accept_license, "the Windows SDK needs --accept-license (https://go.microsoft.com/fwlink/?LinkId=2086102)");
                    sdk::splat(&cache, &v.join("sysroot"))?;
                }
                sdk::fetch_winmd(&cache, &v.join("winmd"))?;
                sdk::fetch_netfx(&cache, &v.join("netfx"))?;
                sdk::fetch_wdk(&cache, &v.join("sysroot"), &v.join("wdk"))
            }
            Assets::Windows { decode_only: true, .. } => windows::decode_payload(&self.corpus(), &v.join("tools/lib")),
            Assets::Windows { iso, lof, all_files, fill, .. } => windows::extract::run_extract(&windows::extract::Cfg {
                iso: iso.clone().expect("required without --decode-only"),
                lof: lof.clone(),
                out: self.corpus(),
                tools: v.join("tools"),
                all_files: *all_files,
                fill: *fill,
            }),
            Assets::Check { all_files } => windows::check(&self.corpus(), *all_files),
            Assets::Symbols => symbols::fetch_all(&self.corpus(), &v.join("symbols")),
        }
    }

    fn strategy(&self, s: Strategy, h: &HeaderOpts, bins: &mut Option<Binaries>) -> Result<()> {
        let out = |file: &str| self.facts().join(file);
        let v = &self.vendor;
        let netfx = sdk::find_netfx(&v.join("netfx"));
        let name = s.to_possible_value().unwrap();
        eprintln!("== {}", name.get_name());
        match s {
            Strategy::Headers | Strategy::KernelHeaders => {
                let kernel = s == Strategy::KernelHeaders;
                if netfx.is_none() && !kernel {
                    eprintln!("no .NET Framework SDK; `commie assets sdk` fetches it");
                }
                let wdk = sdk::find_wdk(&v.join("wdk"));
                if wdk.is_none() {
                    eprintln!("no WDK; `commie assets sdk` fetches it");
                    if kernel {
                        return Ok(());
                    }
                }
                let partial = h.filter.is_some() || h.sample.is_some();
                let file = if kernel { facts::headers::KERNEL_FILE } else { facts::headers::FILE };
                return facts::headers::run(&facts::headers::Cfg {
                    sysroot: v.join("sysroot"),
                    out: out(&if partial { file.replace(".json", ".partial.json") } else { file.into() }),
                    work: self.out.join(if kernel { "work/kernel-headers" } else { "work/headers" }),
                    wdk,
                    kernel,
                    sdk_version: h.sdk_version.clone(),
                    keep: h.keep,
                    filter: h.filter.clone(),
                    netfx,
                    sample: h.sample,
                    pch: !h.no_pch,
                    batch: !h.no_batch,
                });
            }
            Strategy::Winmd => {
                let meta = v.join(format!("winmd/Windows Kits/10/UnionMetadata/{}.0/Windows.winmd", h.sdk_version));
                return facts::winmd::run(&meta, self.extracted().as_deref(), &out(facts::winmd::FILE));
            }
            Strategy::Typelibs => {
                let mut inputs = vec![v.join("sysroot/sdk/lib/um/x86_64")];
                inputs.extend(netfx.map(|n| n.join("../../Lib/um/x64")));
                return facts::typelib::run(&inputs, self.extracted().as_deref(), &out(facts::typelib::FILE));
            }
            Strategy::Components => return facts::components::run(&self.corpus(), &out(facts::components::FILE)),
            Strategy::Registry => return facts::registry::run(&self.corpus(), &out(facts::registry::FILE)),
            _ => {}
        }
        if bins.is_none() {
            *bins = Some(self.binaries()?);
        }
        let bins = bins.as_ref().unwrap();
        match s {
            Strategy::Proxies => facts::proxy::run(bins, &out(facts::proxy::FILE)),
            Strategy::Atl => facts::atl::run(bins, &out(facts::atl::FILE)),
            Strategy::Queryinterface => facts::queryinterface::run(bins, &out(facts::queryinterface::FILE)),
            Strategy::Activation => facts::activation::run(bins, &self.corpus(), &out(facts::activation::FILE)),
            Strategy::Vftables => facts::vftables::run(bins, &out(facts::vftables::FILE)),
            Strategy::GuidSymbols => facts::guidsymbols::run(bins, &out(facts::guidsymbols::FILE)),
            Strategy::References => facts::references::run(bins, &out(facts::references::FILE)),
            _ => unreachable!("handled above"),
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Assets(a) => cli.assets(a),
        Cmd::Facts { strategies, headers } => {
            let all = Strategy::value_variants();
            let mut bins = None;
            for &s in if strategies.is_empty() { all } else { strategies } {
                let t = std::time::Instant::now();
                cli.strategy(s, headers, &mut bins)?;
                eprintln!("   {:.1?}", t.elapsed());
            }
            Ok(())
        }
        Cmd::Qi { file, class } => {
            let mut bins = cli.binaries()?;
            bins.retain(file);
            facts::queryinterface::show(&bins, class)
        }
        Cmd::Activate { file, trace } => {
            let mut bins = cli.binaries()?;
            bins.retain(file);
            facts::activation::show(&bins, &cli.corpus(), trace.as_deref())
        }
        Cmd::Merge => commie_merge::run(&cli.facts(), &cli.catalog()),
        Cmd::Site { url } => commie_site::run(&cli.catalog(), &cli.out.join("site"), url.as_deref()),
    }
}
