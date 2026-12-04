"""Deterministic regressions for the opt-in real-image contract harness."""
import unittest
from unittest.mock import patch

import test_gitea_http_contract as contract


class GiteaContractRegressions(unittest.TestCase):
    def test_setup_failure_cleans_owned_container_and_anonymous_volume(self):
        failed = contract.subprocess.CalledProcessError(125, ["podman", "run"])
        with patch.object(contract.subprocess, "run", side_effect=[failed, None]) as run:
            with self.assertRaises(contract.subprocess.CalledProcessError):
                contract.GiteaHttpContract.setUpClass()
            contract.GiteaHttpContract.doClassCleanups()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args.args[0],
                         ["podman", "rm", "-f", "-v", contract.GiteaHttpContract.name])

    def test_second_factor_contract_checks_invalid_scratch_status(self):
        case = contract.GiteaHttpContract("test_second_factor_statuses")
        op = object()
        with patch.object(case, "session", return_value=op), \
             patch.object(case, "login", return_value=303), \
             patch.object(case, "call") as call:
            call.side_effect = lambda op, path, data=None: (
                (200, "secret: JBSWY3DPEHPK3PXP") if data is None else
                (303 if path.endswith("/enroll") or data.get("passcode") == "123456" else 200, ""))
            with patch.object(contract, "totp", return_value="123456"):
                case.test_second_factor_statuses()
        call.assert_any_call(op, "/user/two_factor/scratch", {"scratch_code": "invalid-scratch"})

    def test_invalid_second_factor_cannot_equal_real_zero_totp(self):
        case = contract.GiteaHttpContract("test_second_factor_statuses")
        submitted = []

        def call(op, path, data=None, headers=None):
            if path.endswith("/enroll"):
                return (303, "") if data else (200, "secret: JBSWY3DPEHPK3PXP")
            if data is None or path.endswith("/scratch"):
                return 200, ""
            submitted.append(data["passcode"])
            # Reproduce the legitimate but rare real code 000000.
            return (303 if data["passcode"] == "000000" else 200), ""

        with patch.object(case, "session", return_value=object()), \
             patch.object(case, "login", return_value=303), \
             patch.object(case, "call", side_effect=call), \
             patch.object(contract, "totp", return_value="000000"):
            case.test_second_factor_statuses()
        self.assertNotEqual(submitted[0], "000000")
        self.assertEqual(submitted[1], "000000")
