"""The Rendezvous mutant must refute each of its two agreement queries."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from run_proverif import rendezvous_mutant_passed


class RendezvousMutantTests(unittest.TestCase):
    def test_requires_both_named_verdicts(self):
        def query(left, right):
            return {"query": f"inj-event({left}(v_6,ii,ir)) ==> inj-event({right}(v_6,ii,ir))",
                    "verdict": "false"}

        initiator = query("InitiatorConfirmed", "ResponderChallenged")
        responder = query("ResponderConfirmed", "InitiatorConfirmed")
        secrecy = {"query": "not attacker(secret)", "verdict": "true"}
        self.assertTrue(rendezvous_mutant_passed([responder, secrecy, initiator]))
        for missing, remaining in ((initiator, responder), (responder, initiator)):
            with self.subTest(missing=missing["query"]):
                self.assertFalse(rendezvous_mutant_passed([remaining, secrecy]))
                for verdict in ("true", "cannot be proved"):
                    self.assertFalse(rendezvous_mutant_passed(
                        [remaining, missing | {"verdict": verdict}, secrecy]))
        self.assertFalse(rendezvous_mutant_passed([initiator, responder, secrecy | {"verdict": "false"}]))
