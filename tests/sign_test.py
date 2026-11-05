import json
import sys
import unittest
from pathlib import Path

# Add project root to sys.path to allow running directly as a standalone script
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mldsa import MLDSA


# class TestMLDSAKeyGen(unittest.TestCase):
#     @classmethod
#     def setUpClass(cls):
#         # json_path = Path(__file__).parent / "internalProjection.json"
#         json_path = "/Users/erfan/Desktop/internalProjection.json"
#         with open(json_path, "r", encoding="utf-8") as f:
#             cls.test_data = json.load(f)
#
#     def test_keygen_internal(self):
#         for group in self.test_data.get("testGroups", []):
#             param_sets = {
#                 "ML-DSA-44": 44,
#                 "ML-DSA-65": 65,
#                 "ML-DSA-87": 87,
#             }
#             param_set = param_sets[group.get("parameterSet")]  # "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
#
#             # Initialize MLDSA instance for this parameter set if required
#             m = MLDSA(param_set)
#
#             for test in group.get("tests", []):
#                 tc_id = test["tcId"]
#                 seed = bytes.fromhex(test["seed"])
#                 expected_pk = bytes.fromhex(test["pk"])
#                 expected_sk = bytes.fromhex(test["sk"])
#
#                 with self.subTest(param_set=param_set, tc_id=tc_id):
#                     actual_pk, actual_sk = m.keygen_internal(seed)
#                     self.assertEqual(
#                         actual_pk,
#                         expected_pk,
#                         f"PK mismatch in group {param_set}, tcId {tc_id}"
#                     )
#                     self.assertEqual(
#                         actual_sk,
#                         expected_sk,
#                         f"SK mismatch in group {param_set}, tcId {tc_id}"
#                     )

class SingleVectorTestCase(unittest.TestCase):

    def __init__(
        self,
        methodName: str = "runTest",
        m: MLDSA | None = None,
        tc_id: int | None = None,
        pk: bytes | None = None,
        sk: bytes | None = None,
        message: bytes | None = None,
        context: bytes | None = None,
        expected_sign: bytes | None = None,
    ):
        super().__init__(methodName=methodName)
        self.m = m
        self.tc_id = tc_id
        self.pk = pk
        self.sk = sk
        self.message = message
        self.context = context
        self.expected_sign = expected_sign

    def runTest(self):
        if self.m is None or self.message is None or self.sk is None:
            self.skipTest("Unparameterized SingleVectorTestCase instance")

        actual_sign = self.m.sign(self.sk, self.message, self.context)
        # actual_pk, actual_sk = self.m.keygen_internal(self.seed)

        self.assertEqual(
            actual_sign,
            self.expected_sign,
            f"PK mismatch on tcId {self.tc_id}",
        )

    def id(self):
        if self.m is not None and self.tc_id is not None:
            return f"{self.__class__.__module__}.{self.__class__.__name__}.ML_DSA_{self.m.mode}_tcId_{self.tc_id}"
        return super().id()

    def shortDescription(self):
        if self.m is not None and self.tc_id is not None:
            return f"ML-DSA-{self.m.mode} tcId {self.tc_id}"
        return super().shortDescription()

def load_tests(loader, standard_tests, pattern):
    # unittest discovery hook to populate the TestSuite dynamically
    suite = unittest.TestSuite()

    json_path = Path("tests/internalProjectionSign.json")

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    target_group = next(
        (g for g in data.get("testGroups", []) if g.get("parameterSet") == "ML-DSA-87"),
        None,
    )
    if target_group is None:
        return suite

    m = MLDSA(MLDSA.ML_DSA_87)

    for test in target_group.get("tests", []):
        case = SingleVectorTestCase(
            m=m,
            tc_id=test["tcId"],
            pk=bytes.fromhex(test["pk"]),
            sk=bytes.fromhex(test["sk"]),
            message=bytes.fromhex(test["message"]),
            context=bytes.fromhex(test["context"]),
            expected_sign=bytes.fromhex(test["signature"])
        )
        suite.addTest(case)
    return suite


if __name__ == "__main__":
    runner = unittest.TextTestRunner(verbosity=2)
    suite = load_tests(None, None, None)
    runner.run(suite)
