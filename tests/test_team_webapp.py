"""The Team web app's behaviour, by running its real script under a stub DOM in Node.

The scenarios are in tests/webapp/scenarios.js. They cover what a browser test would: that one keystroke
cannot approve a proposal nobody has read, that a secret shown once does not outlive the session, and that
the address bar cannot steer the app's requests."""

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "tests" / "webapp" / "scenarios.js"
APP = ROOT / "team" / "memscan_team" / "assets" / "app.js"
NODE = shutil.which("node")


@unittest.skipUnless(NODE and SCENARIOS.is_file() and APP.is_file(), "needs Node and the web app's sources")
class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        done = subprocess.run(
            [NODE, str(SCENARIOS)],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "APP_JS": str(APP)},
            check=False,
        )
        if done.returncode != 0:
            raise AssertionError(f"the scenarios did not run:\n{done.stderr[-2000:]}")
        cls.result = json.loads(done.stdout.strip().splitlines()[-1])

    def test_holding_the_approve_key_approves_one_proposal(self):
        self.assertEqual(self.result["heldKey"], ["1:approve"])

    def test_a_double_tap_does_not_approve_the_next_proposal(self):
        self.assertEqual(self.result["doublePress"]["afterDouble"], ["1:approve"])
        self.assertEqual(
            self.result["doublePress"]["afterWaiting"], ["1:approve", "2:approve"], "a deliberate press still works"
        )

    def test_a_proposal_cannot_be_decided_the_moment_it_appears(self):
        self.assertEqual(self.result["tooSoon"], [])

    def test_typing_a_reason_never_approves(self):
        self.assertEqual(self.result["typingReason"]["focused"], "comment")
        self.assertEqual(self.result["typingReason"]["reviews"], [], "'a' in a reason is a letter, not a decision")

    def test_a_secret_shown_once_does_not_outlive_the_session(self):
        seen = self.result["leftoverSecret"]
        self.assertTrue(seen["shownToAdmin"])
        self.assertFalse(seen["afterSignOut"])
        self.assertTrue(seen["signedInAs"])
        self.assertFalse(seen["shownToNext"], "the next person to sign in on this tab must not see it")
        expired = self.result["expiredSession"]
        self.assertTrue(expired["signInShown"])
        self.assertFalse(expired["secretShown"])

    def test_the_address_bar_cannot_steer_requests(self):
        routes = self.result["hashRoutes"]
        self.assertEqual(routes["#/repos/../events.csv"], [])
        self.assertEqual(routes["#/repos/acme/../../api/users"], [])
        self.assertEqual(routes["#/repos/acme/web"], ["/api/repos/acme/web"])
        self.assertEqual(routes["#/inbox/12x"], [])
        self.assertEqual(routes["#/inbox/3"], [], "a proposal in the list needs no request of its own")

    def test_the_inbox_shows_how_many_are_waiting_and_fetches_the_rest_on_request(self):
        seen = self.result["inboxPaging"]
        self.assertEqual((seen["first"], seen["second"], seen["third"]), (100, 200, 250))
        self.assertTrue(seen["firstSays"] and seen["secondSays"], "the list says how much of it is shown")
        self.assertTrue(seen["buttonGone"], "nothing more to fetch, so nothing offers to")
        self.assertTrue(seen["otherRepositoryShown"], "a busy repository does not hide the others for good")
        self.assertIn("250", seen["badge"], "the count is of what is waiting, not of what was fetched")
        self.assertTrue(seen["title"].startswith("(250)"))
        self.assertIn("249", seen["afterDeciding"])
        self.assertEqual(
            seen["asked"],
            [
                "/api/proposals?status=open&limit=100",
                "/api/proposals?status=open&limit=100&before=151",
                "/api/proposals?status=open&limit=100&before=51",
            ],
            "each page starts below the last proposal already held",
        )

    def test_memory_search_says_how_many_match_and_fetches_the_rest_on_request(self):
        seen = self.result["memoryPaging"]
        self.assertEqual((seen["first"], seen["second"]), (100, 130))
        self.assertTrue(seen["firstSays"] and seen["button"])
        self.assertTrue(seen["secondSays"] and seen["buttonGone"])
        self.assertEqual(
            seen["asked"], ["/api/memories?q=&repo=&limit=100", "/api/memories?q=&repo=&limit=100&offset=100"]
        )

    def test_a_decision_the_repository_did_not_follow_is_shown_as_that(self):
        seen = self.result["repositoryDisagrees"]
        self.assertTrue(seen["overriddenLabel"] and seen["overriddenNotice"] and seen["rowLabel"])
        self.assertFalse(seen["overriddenReopen"], "the text is in effect: there is nothing left to reopen")
        self.assertTrue(seen["skippedLabel"] and seen["skippedReason"] and seen["skippedFlag"])
        self.assertTrue(seen["skippedReopen"])

    def test_a_member_cannot_decide_or_read_the_audit_log(self):
        seen = self.result["memberView"]
        self.assertFalse(seen["askedForEvents"])
        self.assertFalse(seen["activityInNav"])
        self.assertEqual(seen["reviews"], [])


if __name__ == "__main__":
    unittest.main()
