import json
import sys
import unittest
from pathlib import Path

# Add project root to sys.path to allow running directly as a standalone script
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mldsa import MLDSA

class SingleVectorTestCase(unittest.TestCase):

    def __init__(
        self,
        methodName: str = "runTest",
        m: MLDSA | None = None,
        tc_id: int | None = None,
        pk: bytes | None = None,
        signature: bytes | None = None,
        message: bytes | None = None,
        context: bytes | None = None,
        testPassed: bool | None = None,
    ):
        super().__init__(methodName=methodName)
        self.m = m
        self.tc_id = tc_id
        self.pk = pk
        self.signature = signature
        self.message = message
        self.context = context
        self.testPassed = testPassed

    def runTest(self):
        if self.m is None or self.message is None or self.pk is None or self.signature is None:
            self.skipTest("Unparameterized SingleVectorTestCase instance")


        actual_passed = self.m.verify(self.pk, self.message, self.signature, self.context)

        self.assertEqual(
            actual_passed,
            self.testPassed,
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

    json_path = Path("tests/internalProjectionVerify.json")

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    target_group = next(
        (g for g in data.get("testGroups", []) if g.get("parameterSet") == "ML-DSA-65"),
        None,
    )
    if target_group is None:
        return suite
    m = MLDSA(MLDSA.ML_DSA_65)
    for test in target_group.get("tests", []):
        case = SingleVectorTestCase(
            m=m,
            tc_id=test["tcId"],
            pk=bytes.fromhex(test["pk"]),
            signature=bytes.fromhex(test["signature"]),
            message=bytes.fromhex(test["message"]),
            context=bytes.fromhex(test["context"]),
            testPassed=test["testPassed"]
        )
        suite.addTest(case)
    return suite


if __name__ == "__main__":
    runner = unittest.TextTestRunner(verbosity=2)
    suite = load_tests(None, None, None)
    runner.run(suite)
