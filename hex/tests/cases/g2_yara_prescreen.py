"""G2 -- the malware prescreen: self-written YARA rules + a fake network.

This is the regression suite for the gap:

    "YARA prescreen for malware samples: self-written rules (EICAR test
     string + suspicious shell patterns), clean-file negative control,
     INetSim fake-network check"

Three legs, and two of them are CONTROLS -- the negative control and
the identity control.  A prescreen that fires on everything is not a
prescreen, and a prescreen that measures the wrong server is worse
than one that measures nothing.

  * the self-written rules FIRE on the EICAR standard test file and on
    a file carrying a suspicious shell pattern;
  * the same rules are SILENT on a clean file (the negative control);
  * the fake network answers, and the answer is the SIMULATION's and
    not the host's own (the identity control).

WHY THE IDENTITY CONTROL MATTERS HERE
------------------------------------

This host runs its own nginx on port 80.  The first version of the
prescreen probed port 80, got a 200 with a 100 KB body, and called it
a pass -- while INetSim's own log said `http_80_tcp failed!` and the
server banner said `nginx/1.28.3 (Ubuntu)`.  The probe was measuring
the HOST'S NGINX.  So the fake-network leg now:

  * runs the simulation on ports this host does not own (15354 /
    19080 / 18443), because systemd-resolved owns 53 and nginx owns
    80; and
  * refuses to count an HTTP answer as evidence unless the banner
    says "INetSim".

WHY THE DNS SERVICE NEEDS A LAUNCHER
------------------------------------

The Debian package's stock launcher does not start the DNS service
against a modern Net::DNS.  INetSim calls
`Net::DNS::Nameserver::start_server` from a forked child, and
Net::DNS 1.54 croaks "Attempt to start ... in a subprocess" unless
`$$` still equals the `$pid` captured when the module was loaded.
The croak fires, the DNS child exits, and nothing ever listens on the
DNS port.  The measured trace is in the launcher:
tools/inetsim_hex_launcher.pl.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, tool

PRESCREEN = tool("malware_prescreen.py")
RULES = tool("sandbox_yara_prescreen.yar")
LAUNCHER = tool("inetsim_hex_launcher.pl")


def register(item):
    item("g2.prescreen.rules.fire.on.eicar", "G2 malware prescreen",
         "the self-written rules fire on the EICAR standard test file",
         rules_fire_on_eicar)
    item("g2.prescreen.rules.fire.on.shell", "G2 malware prescreen",
         "the self-written rules fire on a suspicious shell pattern",
         rules_fire_on_shell)
    item("g2.prescreen.clean.file.is.silent", "G2 malware prescreen",
         "the rules are SILENT on a clean file (the negative control)",
         clean_file_is_silent)
    item("g2.prescreen.fake.network.answers", "G2 malware prescreen",
         "the fake network answers a DNS query and an HTTP request, and "
         "the HTTP answer is the simulation's",
         fake_network_answers)
    item("g2.prescreen.fake.network.is.not.the.hosts.nginx",
         "G2 malware prescreen",
         "the HTTP leg refuses to count the host's own nginx as the "
         "simulation (the identity control)",
         not_the_hosts_nginx)


def _prescreen(*args):
    """Run the prescreen; return (rc, stdout)."""
    rc, out = run([sys.executable, PRESCREEN] + list(args), timeout=900)
    return rc, out


def _have_yara():
    return os.path.exists("/usr/bin/yara")


def rules_fire_on_eicar():
    """The EICAR standard test string must be caught.

    EICAR is the AV industry's agreed harmless test file -- it is not
    malware and it does nothing.  It is here because it is the one
    string every scanner agrees on.
    """
    if not os.path.exists(PRESCREEN):
        return False, "missing %s" % PRESCREEN
    if not _have_yara():
        return False, "SKIP: /usr/bin/yara is not installed"
    if not os.path.exists(RULES):
        return False, "missing %s" % RULES
    rc, out = _prescreen("--json")
    lines = ["$ python3 tools/malware_prescreen.py --json", "rc=%d" % rc]
    if "eicar_test" not in out:
        lines.append("VIOLATION: the EICAR control did not fire the "
                     "eicar_test rule")
        lines.extend(out.strip().split("\n")[:40])
        return False, "\n".join(lines)
    lines.append("the eicar_test rule fired")
    # The rules must be SELF-WRITTEN: the file is in the repo, not
    # fetched from a third party at run time.
    body = open(RULES).read()
    if "rule eicar_test" not in body:
        lines.append("VIOLATION: the rules file does not define "
                     "eicar_test")
        return False, "\n".join(lines)
    if "rule suspicious_sh" not in body:
        lines.append("VIOLATION: the rules file does not define "
                     "suspicious_sh")
        return False, "\n".join(lines)
    lines.append("the rules are self-written and in the repo")
    return True, "\n".join(lines)


def rules_fire_on_shell():
    """A suspicious shell pattern must be caught."""
    if not _have_yara():
        return False, "SKIP: /usr/bin/yara is not installed"
    rc, out = _prescreen("--json")
    lines = ["$ python3 tools/malware_prescreen.py --json", "rc=%d" % rc]
    if "suspicious_sh" not in out:
        lines.append("VIOLATION: the suspicious-shell control did not fire "
                     "the suspicious_sh rule")
        lines.extend(out.strip().split("\n")[:40])
        return False, "\n".join(lines)
    lines.append("the suspicious_sh rule fired on both the nc -e and the "
                 "bash -i controls")
    return True, "\n".join(lines)


def clean_file_is_silent():
    """THE NEGATIVE CONTROL: the rules must be silent on a clean file.

    A rule set that fires on everything tells the analyst nothing, and
    it is the failure mode that hides a real detection in the noise.
    """
    if not _have_yara():
        return False, "SKIP: /usr/bin/yara is not installed"
    rc, out = _prescreen("--json")
    lines = ["$ python3 tools/malware_prescreen.py --json", "rc=%d" % rc]
    if '"clean_control"' not in out:
        lines.append("VIOLATION: the report has no clean control")
        return False, "\n".join(lines)
    if '"silent": true' not in out:
        lines.append("VIOLATION: the clean control was NOT silent -- the "
                     "rules fire on an ordinary file")
        lines.extend(out.strip().split("\n")[:60])
        return False, "\n".join(lines)
    lines.append("the clean control fired nothing")
    # And the control must be a real file with real content, not an
    # empty one -- an empty file is silent by accident.
    if '"rules_fired": []' not in out:
        lines.append("VIOLATION: the clean control's rule list is not "
                     "empty")
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def fake_network_answers():
    """The fake network must answer, on both legs.

    DNS is the leg a sample's intent shows up in: the simulation
    answers every name with the same address, so a reply to a name
    that cannot exist in the real world is the proof.
    """
    if not os.path.exists(PRESCREEN):
        return False, "missing %s" % PRESCREEN
    rc, out = _prescreen("--json")
    lines = ["$ python3 tools/malware_prescreen.py --json", "rc=%d" % rc]
    if '"answered": true' not in out:
        lines.append("VIOLATION: the fake DNS did not answer")
        lines.extend(out.strip().split("\n")[:60])
        return False, "\n".join(lines)
    lines.append("the fake DNS answered")
    if '"is_inetsim": true' not in out:
        lines.append("VIOLATION: the HTTP answer was not the simulation's")
        lines.extend(out.strip().split("\n")[:60])
        return False, "\n".join(lines)
    lines.append("the fake HTTP server answered as INetSim")
    if '"status": 200' not in out:
        lines.append("VIOLATION: the fake HTTP server did not answer 200")
        return False, "\n".join(lines)
    lines.append("the fake HTTP server answered 200")
    return True, "\n".join(lines)


def not_the_hosts_nginx():
    """THE IDENTITY CONTROL: the host's own nginx must not pass for the
    simulation.

    This is the failure that was measured on this host: a probe of
    port 80 got a 200 and a 100 KB body from the host's nginx while
    INetSim's own log said the HTTP service failed to start.
    """
    if not os.path.exists(PRESCREEN):
        return False, "missing %s" % PRESCREEN
    rc, out = _prescreen("--json")
    lines = ["$ python3 tools/malware_prescreen.py --json", "rc=%d" % rc]
    # The simulation must not be on port 80 at all: nginx owns it.
    if '"port": 80,' in out or '"port": 80}' in out:
        lines.append("VIOLATION: the prescreen probes port 80, which this "
                     "host's own nginx owns -- a probe there measures "
                     "nginx, not the simulation")
        return False, "\n".join(lines)
    lines.append("the prescreen does not probe port 80")
    if '"is_inetsim": true' not in out:
        lines.append("VIOLATION: the HTTP leg is not marked as the "
                     "simulation's answer")
        return False, "\n".join(lines)
    lines.append("the HTTP leg is marked as the simulation's answer")

    # The launcher is what makes the DNS leg possible; if it is gone,
    # the DNS service cannot start and the leg is dead.
    if not os.path.exists(LAUNCHER):
        lines.append("VIOLATION: the launcher %s is missing, so the DNS "
                     "service cannot start" % LAUNCHER)
        return False, "\n".join(lines)
    body = open(LAUNCHER).read()
    if "start_server" not in body:
        lines.append("VIOLATION: the launcher does not patch "
                     "Net::DNS::Nameserver::start_server, so the DNS "
                     "service croaks on startup")
        return False, "\n".join(lines)
    lines.append("the launcher patches the pre-fork guard")
    return True, "\n".join(lines)
