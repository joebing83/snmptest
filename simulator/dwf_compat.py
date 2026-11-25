"""Cross-platform loader for the Digilent WaveForms SDK (the AD3 library).

Windows names the library dwf.dll, Linux libdwf.so, macOS a framework, and the dwfconstants.py
helper lives in a different place on each.  `cdll.dwf` only ever worked on Windows.

    from dwf_compat import load_dwf, add_sdk_path
    dwf = load_dwf()                 # raises SystemExit with a useful message if missing
    add_sdk_path()                   # so `import dwfconstants` works

Self-test (reports what it finds, never fails the build):   python dwf_compat.py
"""
import os
import sys
from ctypes import cdll

# Where Digilent puts dwfconstants.py, per platform.  First hit wins.
SDK_DIRS = {
    "win32": [r"C:\Program Files (x86)\Digilent\WaveFormsSDK\samples\py",
              r"C:\Program Files\Digilent\WaveFormsSDK\samples\py"],
    "darwin": ["/Applications/WaveForms.app/Contents/Resources/SDK/samples/py"],
    "linux": ["/usr/share/digilent/waveforms/samples/py",
              "/usr/local/share/digilent/waveforms/samples/py"],
}

INSTALL_HINT = {
    "linux": ("Install the WaveForms SDK:  sudo ./setup_pi.sh\n"
              "   or by hand from https://digilent.com/reference/software/waveforms/waveforms-3/start\n"
              "   (needs both the digilent.adept.runtime and digilent.waveforms packages)"),
    "win32": "Install WaveForms from https://digilent.com/reference/software/waveforms/waveforms-3/start",
    "darwin": "Install WaveForms from https://digilent.com/reference/software/waveforms/waveforms-3/start",
}


def _plat():
    return "linux" if sys.platform.startswith("linux") else sys.platform


def sdk_dirs():
    """Candidate directories holding dwfconstants.py, most likely first."""
    dirs = list(SDK_DIRS.get(_plat(), []))
    env = os.environ.get("WAVEFORMS_SDK")       # escape hatch for an unusual install
    if env:
        dirs.insert(0, env)
    return dirs


def add_sdk_path():
    """Put the WaveForms python samples dir on sys.path so `import dwfconstants` works.

    Returns the directory used, or None.  Never raises: the caller's import gives the real error.
    """
    for d in sdk_dirs():
        if os.path.isfile(os.path.join(d, "dwfconstants.py")):
            if d not in sys.path:
                sys.path.append(d)
            return d
    return None


def load_dwf():
    """Load the WaveForms runtime library.  Raises SystemExit with install help if it is missing."""
    p = _plat()
    if p == "win32":
        names = ["dwf.dll", "dwf"]
    elif p == "darwin":
        names = ["/Library/Frameworks/dwf.framework/dwf", "libdwf.dylib"]
    else:
        names = ["libdwf.so.3", "libdwf.so", "libdwf.so.2"]
    errs = []
    for n in names:
        try:
            lib = cdll.LoadLibrary(n)
        except OSError as e:
            errs.append("%s: %s" % (n, e))
            continue
        add_sdk_path()
        return lib
    raise SystemExit("WaveForms SDK not found (tried %s).\n   %s\n   Details: %s"
                     % (", ".join(names), INSTALL_HINT.get(p, ""), "; ".join(errs)))


def describe():
    """One-line status, for start-up banners and the installer."""
    try:
        lib = load_dwf()
    except SystemExit as e:
        return "WaveForms SDK: NOT FOUND (%s)" % str(e).splitlines()[0]
    from ctypes import create_string_buffer
    v = create_string_buffer(32)
    try:
        lib.FDwfGetVersion(v)
        ver = v.value.decode() or "?"
    except Exception:  # noqa: BLE001
        ver = "?"
    return "WaveForms SDK: loaded, version %s, samples dir %s" % (ver, add_sdk_path() or "not found")


if __name__ == "__main__":
    print("platform :", sys.platform)
    print("sdk dirs :", ", ".join(sdk_dirs()) or "(none known)")
    print(describe())
    d = add_sdk_path()
    if d:
        try:
            import dwfconstants  # noqa: F401
            print("dwfconstants: import OK from", d)
        except Exception as e:  # noqa: BLE001
            print("dwfconstants: import FAILED:", e)
    else:
        print("dwfconstants: samples dir not found (AD3 modes will not start)")
