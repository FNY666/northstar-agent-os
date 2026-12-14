import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, expect

def register(item):
    item("ios.ipa.loon.static", "G0-G2 iOS IPA static triage",
         "Loon IPA metadata, Mach-O, FairPlay, class/symbol/string evidence",
         lambda: expect([sys.executable, os.path.join(BASE,"tools","ios_ipa_triage.py"),
                         os.path.join(BASE,"loon-3.3.6.ipa")],
                        ["Bundle: com.ruikq.decar", "MinimumOSVersion: 14.0",
                         "load_commands=97", "FairPlay=DECRYPTED (cryptid=0)",
                         "Objective-C class names: 283", "Symbol names: 1355",
                         "Printable strings (>=5 bytes): 18344"]))
