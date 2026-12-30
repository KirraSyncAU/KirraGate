import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import app

class TestHelpAbout(unittest.TestCase):
    def test_help_about_standard(self):
        html = app.help_page()
        for needle in ("❓ Help", "⭐ About KirraGate", app.VERSION, "Copy system info",
                       "Rasel Mahmud", "Ashi and Arizrah", "KirraSyncAU@gmail.com",
                       "github.com/KirraSyncAU/KirraGate/releases",
                       "github.com/KirraSyncAU/KirraGate/issues", "MIT"):
            self.assertIn(needle, html)
        page = app.page("x", "y")
        self.assertIn("/help#about", page)          # version chip/footer -> About
        self.assertIn("KirraGate " + app.VERSION, page)
if __name__ == "__main__":
    unittest.main()
