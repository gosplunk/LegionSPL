"""Independent paired tests: presence is not complete semantic coverage."""
import unittest
from dataclasses import FrozenInstanceError, replace

from scripts.environment_coverage_authority import (
    CoverageCertificate, CoverageCompleteness as C, CoverageDataset as D,
    CoverageOrigin as O, TrustedCoverageRegistry,
)


class EnvironmentCoverageAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.datasets = (D('identity', 'auth:a'), D('identity', 'auth:b'))
        self.claim = CoverageCertificate('review-17', 'authentication', 'lab-a',
            'profile:37', self.datasets, C.COMPLETE, O.OPERATOR_REVIEWED,
            'deployment-admin', 'review-ticket:17')
        self.registry = TrustedCoverageRegistry((self.claim,))

    def prove(self, **changes):
        args = dict(concept='authentication', environment_id='lab-a',
                    profile_revision='profile:37', datasets=self.datasets)
        args.update(changes)
        return self.registry.prove_exact_coverage(self.claim, **args)

    def test_reviewed_union_requires_every_dataset_and_no_extras(self):
        self.assertTrue(self.prove().proven)
        self.assertTrue(self.prove(datasets=tuple(reversed(self.datasets))).proven)
        for candidate in (self.datasets[:1], self.datasets + (D('other'),),
                          self.datasets + self.datasets[:1]):
            with self.subTest(candidate=candidate):
                self.assertFalse(self.prove(datasets=candidate).proven)

    def test_environment_revision_and_concept_are_exact_authority_boundaries(self):
        self.assertTrue(self.prove().proven)
        for change in ({'environment_id':'lab-b'}, {'profile_revision':'profile:38'},
                       {'concept':'failed authentication'}):
            self.assertFalse(self.prove(**change).proven)

    def test_presence_alias_and_planner_cannot_mint_completeness(self):
        for origin in (O.DATASET_AVAILABILITY, O.FIELD_ALIAS, O.PLANNER_INFERENCE):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    replace(self.claim, origin=origin)
                partial = replace(self.claim, origin=origin, completeness=C.PARTIAL)
                with self.assertRaises(ValueError):
                    TrustedCoverageRegistry((partial,))

    def test_unknown_and_partial_remain_non_authoritative_even_reviewed(self):
        for status in (C.UNKNOWN, C.PARTIAL):
            partial = replace(self.claim, completeness=status)
            registry = TrustedCoverageRegistry((partial,))
            result = registry.prove_exact_coverage(partial, concept='authentication',
                environment_id='lab-a', profile_revision='profile:37', datasets=self.datasets)
            self.assertFalse(result.proven)
            self.assertEqual(result.reason, 'coverage_not_complete')

    def test_issuer_name_and_copied_claim_id_do_not_authorize_forged_claim(self):
        forged = replace(self.claim, datasets=self.datasets[:1])
        result = self.registry.prove_exact_coverage(forged, concept='authentication',
            environment_id='lab-a', profile_revision='profile:37', datasets=forged.datasets)
        self.assertEqual(result.reason, 'coverage_claim_not_registered')
        empty = TrustedCoverageRegistry()
        self.assertFalse(empty.prove_exact_coverage(self.claim, concept='authentication',
            environment_id='lab-a', profile_revision='profile:37', datasets=self.datasets).proven)

    def test_schema_and_immutable_inputs_fail_closed(self):
        with self.assertRaises(FrozenInstanceError):
            self.claim.concept = 'anything'
        for changes in ({'version':'2.0'}, {'datasets':[]}, {'datasets':()},
                        {'evidence_reference':''}, {'completeness':'complete'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.claim, **changes)
        with self.assertRaises(ValueError):
            D('identity*')
        with self.assertRaises(ValueError):
            TrustedCoverageRegistry((self.claim, self.claim))


if __name__ == '__main__':
    unittest.main()
