//! What particular headers expect their includer to have included or defined, and don't say.
//!
//! Goes between the prelude and the header. Headers that many others need are in the preludes.
//! Not here: the SDK's headers for kernel mode or C, which declare nothing COM; TAPI's MSP base
//! classes; cellularapi_oem.h, which includes a file the SDK lacks.

/// (header names, what goes before them)
const PREREQUISITES: &[(&[&str], &str)] = &[
    (&["atlcommem.h"], "#include <atlmem.h>\n"),
    (&["atlxml.h"], "#include <atlstr.h>\n"),
    // Broadcast, video
    (&["bdamedia.h"], "#include <bdatypes.h>\n"),
    (&["atsmedia.h"], "#include <bdatypes.h>\n#include <bdamedia.h>\n"),
    (&["d3d10shader.h", "d3d10_1shader.h"], "#include <d3d10.h>\n"),
    (&["d3dkmdt.h", "d3dukmdt.h"], "#define _D3DKMTHK_H_\n"),
    (&["dmoimpl.h"], "#include <dmo.h>\n"),
    (&["dvp.h"], "#include <ddraw.h>\n"),
    (&["vpconfig.h", "vpnotify.h"], "#include <ddraw.h>\n#include <dvp.h>\n#include <vptype.h>\n"),
    (&["dxva.h"], "#include <evntrace.h>\n#define __DXVA1_DEPRECATED_INTERFACES__ 1\n"),
    (&["dxva2trace.h"], "#include <evntrace.h>\n"),
    (&["dxva2swdev.h"], "#include <evntrace.h>\n#include <dxva2api.h>\n"),
    (&["dxva9typ.h"], "#include <d3d9types.h>\n"),
    (&["mfreadwrite.h"], "#include <mfidl.h>\n"),
    (&["mpegtype.h"], "#include <mmreg.h>\n"),
    // Audio, input
    (&["audiostatemonitorapi.h"], "#include <mmdeviceapi.h>\n"),
    (&["dinputd.h"], "#include <dinput.h>\n"),
    (&["dsconf.h"], "#include <dsound.h>\n"),
    (&["hrtfapoapi.h"], "#include <xapo.h>\n"),
    (&["speventq.h"], "#include <sapiddk.h>\n#include <spddkhlp.h>\n"),
    // Shell, automation, directory
    (&["commoncontrols.h"], "#include <commctrl.h>\n"),
    (&["dsadmin.h"], "#include <iads.h>\n"),
    (&["dsclient.h"], "#include <shlobj.h>\n"),
    (&["uiautomationcoreapi.h"], "#include <uiautomationcore.h>\n"),
    (&["windowssideshow.h", "windowssideshowdriverevents.h"], "#include <windowssideshowapi.h>\n"),
    (&["functiondiscoverykeys_devpkey.h", "photoacquireproperties.h", "wpdmtpextensions.h", "wpdshellextension.h"], "#include <propkeydef.h>\n"),
    (&["functiondiscoverynotification.h"], "#include <functiondiscoveryapi.h>\n"),
    // Only its functions need Office's macros.
    (&["msoav.h"], "#define AVVENDOR\n"),
    // Data, mail, search
    (&["adojet.h", "adomd.h"], "#include <adoint.h>\n"),
    // (As it says. Its other spelling is a member called `or`.)
    (&["query.h"], "#define QUERY_H_RESTRICTION_PERMISSIVE 1\n"),
    (&["tnef.h", "wabapi.h", "wabutil.h"], "#include <wabdefs.h>\n"),
    (&["wabmem.h"], "#include <wabdefs.h>\n#include <wabapi.h>\n"),
    // Devices, printing, telephony
    (&["filterpipelineutil.h"], "#include <filterpipeline.h>\n"),
    (&["nfcdtadev.h"], "#include <nfcsedev.h>\n"),
    (&["printoem.h"], "#include <compstui.h>\n#include <winddiui.h>\n"),
    (&["prdrvcom.h"], "#include <msxml6.h>\n"),
    (&["prcomoem.h"], "#include <msxml6.h>\n#include <compstui.h>\n#include <winddiui.h>\n#include <printoem.h>\n#include <prdrvcom.h>\n"),
    (&["prnasntp.h"], "#include <prnasnot.h>\n"),
    (&["stiusd.h"], "#include <sti.h>\n"),
    (&["wiadef.h"], "#include <wia.h>\n"),
    // `#if WIN32`, which the compiler doesn't define.
    (&["tapi.h", "tapi3.h"], "#undef WIN32\n#define WIN32 1\n"),
    (
        &[
            "anchorsyncdeviceservice.h",
            "bridgedeviceservice.h",
            "calendardeviceservice.h",
            "contactdeviceservice.h",
            "deviceservices.h",
            "fullenumsyncdeviceservice.h",
            "hintsdeviceservice.h",
            "messagedeviceservice.h",
            "metadatadeviceservice.h",
            "notesdeviceservice.h",
            "ringtonedeviceservice.h",
            "statusdeviceservice.h",
            "syncdeviceservice.h",
            "taskdeviceservice.h",
        ],
        "#include <propkeydef.h>\n#define DEFINE_DEVSVCGUID DEFINE_GUID\n#define DEFINE_DEVSVCPROPKEY DEFINE_PROPERTYKEY\n",
    ),
    // Servers, management
    (&["httpcach.h", "iiswebsocket.h"], "#include <httpserv.h>\n"),
    (&["iiisext.h"], "#include <iads.h>\n"),
    (&["webhost.h"], "typedef void **PPVOID;\n"),
    (&["instance.h", "methodco.h", "provider.h", "thrdbase.h", "wbemglue.h"], "#include <fwcommon.h>\n"),
    (&["vswriter.h"], "#include <vss.h>\n"),
    (&["vsbackup.h"], "#include <vss.h>\n#include <vswriter.h>\n"),
    (&["rpcproxy.h"], "#define RPCPROXY_ENABLE_CPP_NO_CINTERFACE\n"),
    // The WDK's, kernel mode: what audio and streaming drivers include first.
    (&["dmusicks.h", "drmk.h"], "#include <portcls.h>\n"),
    (&["kcom.h"], "#include <windef.h>\n#include <ks.h>\n#include <unknown.h>\n"),
];

/// Headers that shift negative constants, which C++ allows since C++20. (Not for all: it looks
/// names in templates up earlier, which ATL and DbgModel.h don't survive.)
const CPP20: &[&str] = &["dxva.h", "dxva9typ.h"];

fn file_name(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase()
}

pub fn cpp20(rel: &str) -> bool {
    CPP20.contains(&file_name(rel).as_str())
}

/// What goes before a header given as `um/Foo.h`.
pub fn of(rel: &str) -> &'static str {
    let name = file_name(rel);
    PREREQUISITES.iter().find(|(h, _)| h.contains(&name.as_str())).map_or("", |x| x.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(of("um/DSAdmin.h"), "#include <iads.h>\n");
        assert_eq!(of("um/shobjidl.h"), "");
        let mut all: Vec<&str> = PREREQUISITES.iter().flat_map(|x| x.0).copied().collect();
        assert!(all.iter().all(|h| *h == h.to_ascii_lowercase()));
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
    }
}
