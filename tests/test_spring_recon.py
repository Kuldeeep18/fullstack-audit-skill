"""Offline Spring Boot recon regression tests."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts"))
import recon


class SpringReconTest(unittest.TestCase):
    def test_manifests(self):
        for name, content in [
            ("pom.xml", "<groupId>org.springframework.boot</groupId>"),
            ("build.gradle", "id 'org.springframework.boot'"),
            ("build.gradle.kts", 'id("org.springframework.boot")'),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / name).write_text(content, encoding="utf-8")
                self.assertIn("Spring Boot", recon.detect_stack(root, list(recon.walk(root)))["technologies"])

    def test_routes(self):
        source = """
@RestController
@RequestMapping("/api/users")
class Users {
    @GetMapping("/{id}")
    public void get() {}
    @PostMapping
    public void create() {}
    @RequestMapping(path = {"/a", "/b"}, method = RequestMethod.PUT)
    public void update() {}
    // @DeleteMapping("/ignored")
}
"""
        routes = recon.spring_routes(source, "Users.java")
        self.assertEqual(
            {(r["route"], tuple(r["methods"])) for r in routes},
            {("/api/users/{id}", ("GET",)), ("/api/users", ("POST",)),
             ("/api/users/a", ("PUT",)), ("/api/users/b", ("PUT",))},
        )


if __name__ == "__main__":
    unittest.main()
