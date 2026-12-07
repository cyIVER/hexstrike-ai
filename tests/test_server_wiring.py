"""Check security wiring without importing the upstream tool handlers."""
import ast
from pathlib import Path
import unittest


SERVER = Path(__file__).resolve().parents[1] / "hexstrike_server.py"


def expression_matches(statement, expected):
    return ast.dump(statement) == ast.dump(ast.parse(expected).body[0])


class ServerWiringTest(unittest.TestCase):
    def test_production_app_installs_gate_and_uses_local_listener(self):
        module = ast.parse(SERVER.read_bytes())
        setup = [i for i, node in enumerate(module.body)
                 if expression_matches(node, "app = Flask(__name__)")]
        gates = [i for i, node in enumerate(module.body)
                 if expression_matches(node, "install_local_access(app)")]
        self.assertEqual(len(setup), 1, "Review production Flask app construction")
        self.assertEqual(len(gates), 1, "Production app must install the access gate")
        self.assertLess(setup[0], gates[0])

        main_test = ast.parse('__name__ == "__main__"', mode="eval").body
        mains = [node for node in module.body if isinstance(node, ast.If)
                 and ast.dump(node.test) == ast.dump(main_test)]
        self.assertEqual(len(mains), 1)
        self.assertTrue(expression_matches(mains[0].body[-1],
                                           "run_local_listener(app, API_HOST, API_PORT)"),
                        "Direct startup must use the restricted listener")
