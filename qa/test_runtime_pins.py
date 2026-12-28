# SPDX-License-Identifier: GPL-3.0-or-later
"""The shipped bouncer is the published rebuild of exactly the committed recipe and tracked upstream release."""
import hashlib
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class BouncerPinTests(unittest.TestCase):
    def test_default_is_the_published_rebuild_of_the_committed_recipe(self):
        build = (ROOT / 'build-images.sh').read_text()
        recipe = ROOT / 'runtime/bouncer'
        published = json.loads((recipe / 'published.json').read_text())
        self.assertRegex(published['image'], r'^ghcr\.io/platypuschan/guardian-runtime/'
                         r'crowdsec-firewall-bouncer@sha256:[a-f0-9]{64}$')
        self.assertIn('bouncer_image="${CROWDSEC_FIREWALL_BOUNCER_IMAGE:-%s}"' % published['image'], build)
        content = b''.join((recipe / name).read_bytes() for name in ('Containerfile', 'security-deps.patch'))
        self.assertEqual(published['recipe_sha256'], hashlib.sha256(content).hexdigest(),
                         'runtime/bouncer changed: publish it and record the new digest')

    def test_tracked_upstream_release_is_the_rebuilt_one(self):
        build = (ROOT / 'build-images.sh').read_text()
        upstream = re.search(r'(?m)^bouncer_upstream="([^"]+)"$', build).group(1)
        self.assertIn('FROM %s AS upstream\n' % upstream, (ROOT / 'runtime/bouncer/Containerfile').read_text())


if __name__ == '__main__':
    unittest.main()
