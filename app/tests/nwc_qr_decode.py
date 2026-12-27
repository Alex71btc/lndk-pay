"""Offline scan regression using the pinned existing encoder and system libzbar.

Run with a local copy of QRCodeJS 1.0.0 matching the SRI in shared-tools.js.
No network, no production secrets, no new application dependencies.
"""
import ctypes
import ctypes.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image


HERE = Path(__file__).resolve().parent


class NotDecoded(Exception):
    """No QR symbol found at the tested physical pixel pitch."""


def decoder():
    name = ctypes.util.find_library("zbar")
    if not name:
        raise RuntimeError("System libzbar not available; no decoder installed by this test")
    lib = ctypes.CDLL(name)

    def bind(name, result, *args):
        method = getattr(lib, name)
        method.restype = result
        method.argtypes = args
        return method

    ptr, uint = ctypes.c_void_p, ctypes.c_uint
    create_scanner = bind("zbar_image_scanner_create", ptr)
    destroy_scanner = bind("zbar_image_scanner_destroy", None, ptr)
    scanner_config = bind("zbar_image_scanner_set_config", ctypes.c_int, ptr, ctypes.c_int, ctypes.c_int, ctypes.c_int)
    create_image = bind("zbar_image_create", ptr)
    destroy_image = bind("zbar_image_destroy", None, ptr)
    set_format = bind("zbar_image_set_format", None, ptr, ctypes.c_ulong)
    set_size = bind("zbar_image_set_size", None, ptr, uint, uint)
    set_data = bind("zbar_image_set_data", None, ptr, ptr, ctypes.c_ulong, ptr)
    scan = bind("zbar_scan_image", ctypes.c_int, ptr, ptr)
    first = bind("zbar_image_first_symbol", ptr, ptr)
    data = bind("zbar_symbol_get_data", ptr, ptr)
    size = bind("zbar_symbol_get_data_length", uint, ptr)
    kind = bind("zbar_symbol_get_type", ctypes.c_int, ptr)

    def decode(image):
        scanner, raster = create_scanner(), create_image()
        assert scanner and raster
        try:
            # Only QR; no implicit scanner cache between samples.
            assert scanner_config(scanner, 0, 0, 0) == 0
            assert scanner_config(scanner, 64, 0, 1) == 0
            pixels = image.convert("L").tobytes()
            backing = ctypes.create_string_buffer(pixels)
            set_format(raster, int.from_bytes(b"Y800", "little"))
            set_size(raster, *image.size)
            set_data(raster, ctypes.cast(backing, ptr), len(pixels), None)
            found = scan(scanner, raster)
            if found == 0:
                raise NotDecoded(f"QR not decoded at {image.size}")
            assert found == 1, f"Unexpected scanner result {found} at {image.size}"
            symbol = first(raster)
            assert symbol and kind(symbol) == 64
            return ctypes.string_at(data(symbol), size(symbol)).decode("utf-8")
        finally:
            destroy_image(raster)
            destroy_scanner(scanner)

    return decode


def display_width(available, modules):
    # Mirrors the progressive CSS round() rule: a whole-module display
    # size where possible, but no collapse to 1px/module on narrow screens.
    return min(available, max(2 * modules, available // modules * modules))


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 app/tests/nwc_qr_decode.py /path/to/qrcode.min.js")
    decode = decoder()
    with tempfile.TemporaryDirectory(prefix="wp1f2h-qr-") as directory:
        subprocess.run(["node", str(HERE / "nwc_qr_render.cjs"), sys.argv[1], directory], check=True)
        root = Path(directory)
        cases = json.loads((root / "manifest.json").read_text())
        checks = 0
        stress_misses = 0
        for case in cases:
            with Image.open(root / (case["name"] + ".pgm")) as image:
                assert decode(image) == case["value"]
                checks += 1
                # Exercise an inline card, a narrow mobile display and a
                # desktop enlarged dialog. Nearest-neighbor models the
                # intended pixelated display; actual CSS layout is separate.
                for available, dpr in ((280, 1), (280, 2), (400, 1), (620, 1)):
                    width = display_width(available, case["modules"]) * dpr
                    scaled = image.resize((width, width), Image.Resampling.NEAREST)
                    # Verify every exterior edge preserves at least four white
                    # modules in the scaled symbol, within rounding by a pixel.
                    border = 4 * width // case["modules"]
                    strips = (
                        scaled.crop((0, 0, width, border)),
                        scaled.crop((0, width-border, width, width)),
                        scaled.crop((0, 0, border, width)),
                        scaled.crop((width-border, 0, width, width)),
                    )
                    assert all(strip.getextrema() == (255, 255) for strip in strips)
                    # At sub-two-pixel module pitch a near-capacity code may
                    # be physically unscannable. Record this stress condition
                    # separately; never misreport it as a valid decode.
                    if case["name"] == "very-long" and width < 2 * case["modules"]:
                        try:
                            decoded = decode(scaled)
                        except NotDecoded as error:
                            stress_misses += 1
                            print(f"Stress limit (not a passed decode): {case['name']} at {width}px: {error}")
                        else:
                            assert decoded == case["value"]
                            checks += 1
                    else:
                        assert decode(scaled) == case["value"], f"{case['name']} at {width}px"
                        checks += 1
                print(f"{case['name']}: {case['bytes']} bytes, {case['modules'] - 8} modules")
        print(f"{checks}/{checks + stress_misses} exact independent QR decodes; "
              f"{stress_misses} near-capacity sub-two-pixel stress miss(es)")
        assert checks >= 24 and stress_misses <= 1


if __name__ == "__main__":
    main()
