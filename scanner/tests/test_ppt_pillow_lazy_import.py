"""PPT generators must import without Pillow; raster helpers still require it."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = {
    "generate_security_seminar_template_ppt": REPO_ROOT
    / "scripts"
    / "generate_security_seminar_template_ppt.py",
    "generate_ai_devsecops_ppt": REPO_ROOT / "scripts" / "generate_ai_devsecops_ppt.py",
}


def load_module(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS[name])
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class PillowLazyImportTests(unittest.TestCase):
    def test_generators_import_when_pillow_is_absent(self) -> None:
        with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
            for name in SCRIPTS:
                module = load_module(name)
                self.assertIsNone(module.Image)

    def test_seminar_xml_prune_runs_without_pillow(self) -> None:
        with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
            module = load_module("generate_security_seminar_template_ppt")
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "[Content_Types].xml").write_text(
                    """<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  <Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>
""",
                    encoding="utf-8",
                )
                (root / "_rels").mkdir()
                (root / "_rels" / ".rels").write_text(
                    """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>
""",
                    encoding="utf-8",
                )
                (root / "ppt").mkdir()
                (root / "ppt" / "presentation.xml").write_text("<presentation/>", encoding="utf-8")
                (root / "ppt" / "_rels").mkdir()
                (root / "ppt" / "_rels" / "presentation.xml.rels").write_text(
                    """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>
""",
                    encoding="utf-8",
                )
                (root / "ppt" / "slides").mkdir()
                (root / "ppt" / "slides" / "slide1.xml").write_text("<slide/>", encoding="utf-8")
                (root / "ppt" / "slides" / "_rels").mkdir()
                (root / "ppt" / "slides" / "_rels" / "slide1.xml.rels").write_text(
                    """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/image1.png"/>
</Relationships>
""",
                    encoding="utf-8",
                )
                (root / "ppt" / "media").mkdir()
                (root / "ppt" / "media" / "image1.png").write_text("keep", encoding="utf-8")
                (root / "ppt" / "slides" / "slide2.xml").write_text("<slide/>", encoding="utf-8")
                (root / "ppt" / "media" / "image2.png").write_text("drop", encoding="utf-8")

                module.prune_unreachable_parts(root)

                self.assertTrue((root / "ppt" / "media" / "image1.png").exists())
                self.assertFalse((root / "ppt" / "media" / "image2.png").exists())

    def test_raster_helpers_fail_closed_without_pillow(self) -> None:
        with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
            seminar = load_module("generate_security_seminar_template_ppt")
            deck = load_module("generate_ai_devsecops_ppt")
            with self.assertRaises(ImportError) as seminar_err:
                seminar.prepare_image(Path("missing.png"), Path("out.jpg"), (100, 100), "label")
            with self.assertRaises(ImportError) as deck_err:
                deck.new_slide()
            self.assertIn("Pillow is required", str(seminar_err.exception))
            self.assertIn("Pillow is required", str(deck_err.exception))


if __name__ == "__main__":
    unittest.main()
