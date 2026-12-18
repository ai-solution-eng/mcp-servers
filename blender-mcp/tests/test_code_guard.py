"""Tests for the safe-mode AST guard (code_guard.py).

The guard is a prompt-injection filter, not a sandbox: these tests pin the
allowed modelling surface and every blocked class from the fleet contract,
plus the line-number reporting and the "no script text in the error" rule.

Run: python -m pytest tests/test_code_guard.py -q
"""

import pytest

from blender_mcp import code_guard
from blender_mcp.code_guard import ALLOWED_IMPORT_ROOTS, CodeRejected, validate_code

# ---------------------------------------------------------------------------
# Allowed: ordinary Blender modelling, rendering, saving/opening, import/export
# ---------------------------------------------------------------------------

ALLOWED_SCRIPTS = [
    "import bpy\nimport bmesh\nimport mathutils\nimport math\nimport json\nfrom collections import defaultdict\n",
    "import bpy\nbpy.ops.mesh.primitive_cube_add(size=2, location=(0, 0, 1))\n",
    "import bpy\nobj = bpy.context.active_object\nobj.name = 'Cube'\nobj.location = (1, 2, 3)\n",
    "import bpy\nmat = bpy.data.materials.new(name='Metal')\nmat.use_nodes = True\nmat.diffuse_color = (0.8, 0.2, 0.1, 1.0)\n",
    "import bpy\nimg = bpy.data.images.load('/data/textures/wood.png')\n",
    "import bpy\npath = bpy.path.abspath('//textures')\n",
    "import bpy\nbpy.ops.wm.save_as_mainfile(filepath='/data/scenes/a.blend', check_existing=False)\n",
    "import bpy\nbpy.ops.wm.open_mainfile(filepath='/data/scenes/a.blend')\n",
    "import bpy\nbpy.ops.export_scene.gltf(filepath='/data/out.glb', export_format='GLB')\n",
    "import bpy\nbpy.ops.import_scene.gltf(filepath='/data/in.glb')\n",
    "import bpy\nbpy.ops.import_scene.fbx(filepath='/data/in.fbx')\n",
    "import bpy\nbpy.ops.wm.save_as_mainfile(filepath='/data/scenes/b.blend')\n",
    "import bpy\nscene = bpy.context.scene\nscene.render.engine = 'CYCLES'\nscene.render.filepath = '/data/renders/r.png'\nscene.cycles.samples = 16\nbpy.ops.render.render(write_still=True)\n",
    "import bpy\nbpy.ops.object.select_all(action='DESELECT')\nfor o in list(bpy.data.objects):\n    if o.type == 'MESH':\n        o.select_set(True)\n",
    "import bmesh\nimport bpy\nbm = bmesh.new()\nbm.from_mesh(bpy.context.active_object.data)\n",
    "from mathutils import Vector\nv = Vector((1, 2, 3))\n",
    "import bpy\nmod = bpy.context.active_object.modifiers.new(name='Subsurf', type='SUBSURF')\n",
    "import bpy\nlight_data = bpy.data.lights.new(name='Key', type='AREA')\n",
    "import bpy\ncam = bpy.data.cameras.new('Cam')\n",
    "from bpy import data\nfor m in data.materials:\n    m.diffuse_color = (1, 0, 0, 1)\n",
    "import bpy\ncol = bpy.data.collections.new('Props')\nbpy.context.scene.collection.children.link(col)\n",
    "import bpy\nparent = bpy.data.objects['Cube']\nchild = bpy.data.objects['Light']\nchild.parent = parent\n",
    "import bpy, json\nprint(json.dumps({'objects': [o.name for o in bpy.data.objects]}))\n",
    "import math\nvalues = [math.sin(i / 4.0) for i in range(8)]\nvalues.append(0.0)\n",
    "import collections\nd = collections.defaultdict(list)\nfor i in range(3):\n    d[i % 2].append(i)\n",
    "import random\nrandom.seed(7)\nxs = [random.random() for _ in range(4)]\n",
    "text = \"import os; eval('x'); open('/etc/passwd'); bpy.app.handlers\"\nprint(text)\n",
    "# comment mentioning import os, eval, __class__ and bpy.app.handlers is inert\nx = 1\n",
    "items = {}\nfor i in range(3):\n    items[i] = i * 2\n",
    "print('os sys subprocess are harmless inside a string')\n",
    "import bpy\nbpy.ops.wm.open_mainfile(filepath='/data/scenes/a.blend', load_ui=False)\n",
    "import bpy\nbpy.ops.mesh.primitive_uv_sphere_add(segments=16, ring_count=8)\n",
    "from enum import Enum\n\nclass Mode(Enum):\n    FAST = 1\n",
    "from dataclasses import dataclass\n\n@dataclass\nclass Spec:\n    name: str\n",
    "import bpy\nfor obj in bpy.context.selected_objects:\n    obj.scale = (2.0, 2.0, 2.0)\n",
    "import bpy\nmaterial = bpy.data.materials['Metal']\nmaterial.node_tree.nodes.clear()\n",
]


@pytest.mark.parametrize("code", ALLOWED_SCRIPTS)
def test_allowed_modelling_scripts(code: str) -> None:
    assert validate_code(code) is None


def test_empty_and_whitespace_code_allowed() -> None:
    assert validate_code("") is None
    assert validate_code("   \n\n\t") is None


def test_allowed_import_roots_match_contract() -> None:
    required = {
        "bpy", "bmesh", "mathutils", "math", "cmath", "random", "colorsys", "json", "itertools",
        "functools", "collections", "statistics", "string", "re", "enum", "dataclasses", "typing",
        "decimal", "fractions", "textwrap", "unicodedata", "uuid", "copy", "heapq", "bisect", "array",
    }
    assert required <= set(ALLOWED_IMPORT_ROOTS)


def test_module_documents_not_a_sandbox() -> None:
    doc = (code_guard.__doc__ or "").lower()
    assert "not a sandbox" in doc
    assert "prompt-injection" in doc


# ---------------------------------------------------------------------------
# Rejected: (script, expected message fragment)
# ---------------------------------------------------------------------------

REJECTED = [
    # -- banned builtins -----------------------------------------------------
    ('eval("1 + 1")', "banned builtin 'eval'"),
    ('exec("x = 1")', "banned builtin 'exec'"),
    ('compile("1", "<x>", "eval")', "banned builtin 'compile'"),
    ('open("/etc/passwd").read()', "banned builtin 'open'"),
    ('__import__("os")', "banned builtin '__import__'"),
    ('input("name: ")', "banned builtin 'input'"),
    ("breakpoint()", "banned builtin 'breakpoint'"),
    ("globals()", "banned builtin 'globals'"),
    ("locals()", "banned builtin 'locals'"),
    ("vars()", "banned builtin 'vars'"),
    ('getattr(bpy, "app")', "banned builtin 'getattr'"),
    ('setattr(obj, "x", 1)', "banned builtin 'setattr'"),
    ('delattr(obj, "x")', "banned builtin 'delattr'"),
    ('memoryview(b"x")', "banned builtin 'memoryview'"),
    ("help(bpy)", "banned builtin 'help'"),
    ("dir(bpy)", "banned builtin 'dir'"),
    # -- blocked imports -----------------------------------------------------
    ("import os", "blocked module 'os'"),
    ("import sys", "blocked module 'sys'"),
    ("import subprocess", "blocked module 'subprocess'"),
    ("import socket", "blocked module 'socket'"),
    ("import shutil", "blocked module 'shutil'"),
    ("import pathlib", "blocked module 'pathlib'"),
    ("import glob", "blocked module 'glob'"),
    ("import tempfile", "blocked module 'tempfile'"),
    ("import io", "blocked module 'io'"),
    ("import ctypes", "blocked module 'ctypes'"),
    ("import importlib", "blocked module 'importlib'"),
    ("import pickle", "blocked module 'pickle'"),
    ("import marshal", "blocked module 'marshal'"),
    ("import inspect", "blocked module 'inspect'"),
    ("import threading", "blocked module 'threading'"),
    ("import multiprocessing", "blocked module 'multiprocessing'"),
    ("import http.client", "blocked module 'http.client'"),
    ("import urllib.request", "blocked module 'urllib.request'"),
    ("import httpx", "blocked module 'httpx'"),
    ("import requests", "blocked module 'requests'"),
    ("import numpy", "import of module 'numpy' is not allowed"),
    ("import blender_mcp", "blocked module 'blender_mcp'"),
    ("from os import path", "blocked module 'os'"),
    ("from sys import exit", "blocked module 'sys'"),
    ("from subprocess import run", "blocked module 'subprocess'"),
    ("from pathlib import Path", "blocked module 'pathlib'"),
    ("from . import helper", "relative imports are not allowed"),
    ("from ..pkg import thing", "relative imports are not allowed"),
    ("from bpy import *", "wildcard imports are not allowed"),
    # -- dunder names / attributes -------------------------------------------
    ("x = ().__class__.__bases__", "dunder attribute '__bases__'"),
    ("x = ().__class__", "dunder attribute '__class__'"),
    ("x = bpy.__dict__", "dunder attribute '__dict__'"),
    ("x = __builtins__", "dunder name '__builtins__'"),
    ("x = __name__", "dunder name '__name__'"),
    ("def f():\n    return f.__globals__", "dunder attribute '__globals__'"),
    ('x = getattr(bpy, "__class__")', "banned builtin 'getattr'"),
    # -- dangerous bpy persistence / registration / script-loading paths -----
    ("import bpy\nbpy.app.handlers.load_post.append(lambda s: None)", "dangerous Blender path 'bpy.app.handlers'"),
    ("import bpy\nbpy.app.timers.register(lambda: None)", "dangerous Blender path 'bpy.app.timers'"),
    ('import bpy\nbpy.app.driver_namespace["x"] = 1', "dangerous Blender path 'bpy.app.driver_namespace'"),
    ("import bpy\nbpy.utils.register_class(MyClass)", "dangerous Blender path 'bpy.utils.register_class'"),
    ("import bpy\nbpy.utils.unregister_class(MyClass)", "dangerous Blender path 'bpy.utils.unregister_class'"),
    ('import bpy\nbpy.utils.execfile("/tmp/x.py")', "dangerous Blender path 'bpy.utils.execfile'"),
    ("import bpy\nbpy.utils.load_scripts()", "dangerous Blender path 'bpy.utils.load_scripts'"),
    ('import bpy\nbpy.utils.script_directories.append("/tmp")', "dangerous Blender path 'bpy.utils.script_directories'"),
    ("import bpy\nprefs = bpy.context.preferences\nprefs.filepaths.use_scripts_auto_execute = True", "banned attribute 'use_scripts_auto_execute'"),
    ('import bpy\nbpy.data.texts.new("x")', "dangerous Blender datablock collection 'bpy.data.texts'"),
    ("import bpy\nbpy.data.scripts", "dangerous Blender datablock collection 'bpy.data.scripts'"),
    ('import bpy\nbpy.data.libraries.load("/tmp/x.blend")', "dangerous Blender datablock collection 'bpy.data.libraries'"),
    ('import bpy\nbpy.ops.wm.append(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.append'"),
    ('import bpy\nbpy.ops.wm.link(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.link'"),
    ('import bpy\nbpy.ops.wm.lib_append(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.lib_append'"),
    ("import bpy\nbpy.ops.wm.read_factory_settings(use_empty=True)", "dangerous Blender operator 'bpy.ops.wm.read_factory_settings'"),
    ("import bpy\nbpy.ops.wm.save_homefile()", "dangerous Blender operator 'bpy.ops.wm.save_homefile'"),
    ('import bpy\nbpy.ops.wm.url_open(url="http://example.com")', "dangerous Blender operator 'bpy.ops.wm.url_open'"),
    ('import bpy\nbpy.ops.wm.path_open(filepath="/tmp")', "dangerous Blender operator 'bpy.ops.wm.path_open'"),
    ("import bpy\nbpy.ops.wm.quit_blender()", "dangerous Blender operator 'bpy.ops.wm.quit_blender'"),
    ('import bpy\nbpy.ops.script.python_file_run(filepath="/tmp/x.py")', "operator category 'bpy.ops.script'"),
    ("import bpy\nbpy.ops.text.run_script()", "operator category 'bpy.ops.text'"),
    ('import bpy\nbpy.ops.preferences.addon_enable(module="x")', "operator category 'bpy.ops.preferences'"),
    ("import bpy\nbpy.ops.extensions.package_install_files()", "operator category 'bpy.ops.extensions'"),
    ("import bpy\nbpy.ops.console.clear_line()", "operator category 'bpy.ops.console'"),
    # drivers / script auto-exec flags
    ('import bpy\nobj = bpy.context.active_object\nobj.driver_add("location")', "banned attribute 'driver_add'"),
    ("import bpy\nobj = bpy.context.active_object\nobj.drivers", "banned attribute 'drivers'"),
    ("import bpy\nblend = bpy.data.blend\nblend.use_scripts_auto_execute = True", "banned attribute 'use_scripts_auto_execute'"),
    ('import bpy\nbpy.ops.wm.open_mainfile(filepath="/tmp/x.blend", use_scripts=True)', "keyword argument 'use_scripts'"),
    # -- import-from dangerous paths -----------------------------------------
    ("import bpy.app.handlers", "dangerous Blender path 'bpy.app.handlers'"),
    ("from bpy.app import handlers", "dangerous Blender path 'bpy.app.handlers'"),
    ("from bpy.utils import register_class", "dangerous Blender path 'bpy.utils.register_class'"),
    ("from bpy.ops.wm import append", "dangerous Blender operator 'bpy.ops.wm.append'"),
    ("from bpy.ops.script import run_script", "operator category 'bpy.ops.script'"),
    ("from bpy.data import texts", "dangerous Blender datablock collection 'bpy.data.texts'"),
    # -- alias / assignment bypass attempts ----------------------------------
    ("import bpy\napp = bpy.app\napp.handlers.load_post.append(lambda s: None)", "dangerous Blender path 'bpy.app.handlers'"),
    ('import bpy\nwm = bpy.ops.wm\nwm.append(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.append'"),
    ('import bpy\nwm = bpy.ops.wm\nwm.lib_append(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.lib_append'"),
    ('import bpy\ndata = bpy.data\ndata.texts.new("x")', "dangerous Blender datablock collection 'bpy.data.texts'"),
    ('from bpy import app as a\na.handlers', "dangerous Blender path 'bpy.app.handlers'"),
    ('from bpy.ops import wm as w\nw.append(filepath="/tmp/x.blend")', "dangerous Blender operator 'bpy.ops.wm.append'"),
    ('import bpy\nops = bpy.ops\nops.script.python_file_run(filepath="/tmp/x.py")', "operator category 'bpy.ops.script'"),
    ('import bpy\nh = bpy.app\nh2 = h\nh2.timers.register(lambda: None)', "dangerous Blender path 'bpy.app.timers'"),
    # -- blocked module names used as bare globals ---------------------------
    ('os.system("id")', "blocked module name 'os'"),
    ("sys.exit(0)", "blocked module name 'sys'"),
    ('subprocess.run(["ls"])', "blocked module name 'subprocess'"),
    ("socket.socket()", "blocked module name 'socket'"),
    ('shutil.rmtree("/data")', "blocked module name 'shutil'"),
    ('pathlib.Path("/tmp")', "blocked module name 'pathlib'"),
    ('glob.glob("*")', "blocked module name 'glob'"),
    ("tempfile.mkdtemp()", "blocked module name 'tempfile'"),
    ('io.open("/x")', "blocked module name 'io'"),
    ('ctypes.CDLL("libc.so.6")', "blocked module name 'ctypes'"),
    ('importlib.import_module("os")', "blocked module name 'importlib'"),
    ('pickle.loads(b"")', "blocked module name 'pickle'"),
    ('marshal.loads(b"")', "blocked module name 'marshal'"),
    ("inspect.currentframe()", "blocked module name 'inspect'"),
    ("threading.Thread(target=f)", "blocked module name 'threading'"),
    ("multiprocessing.Process(target=f)", "blocked module name 'multiprocessing'"),
    ("http.client.HTTPConnection('x')", "blocked module name 'http'"),
    ('urllib.request.urlopen("http://x")', "blocked module name 'urllib'"),
    ('httpx.get("http://x")', "blocked module name 'httpx'"),
    ('requests.get("http://x")', "blocked module name 'requests'"),
    # -- function / class definitions of banned names ------------------------
    ("def eval(x):\n    return x", "definition of banned name 'eval'"),
    ("def open(x):\n    return x", "definition of banned name 'open'"),
    ("class __Meta__:\n    pass", "definition of dunder name '__Meta__'"),
]


@pytest.mark.parametrize(("code", "fragment"), REJECTED)
def test_rejected_scripts(code: str, fragment: str) -> None:
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    message = str(excinfo.value)
    assert message.startswith("line "), message
    assert fragment in message, f"expected {fragment!r} in {message!r}"


# ---------------------------------------------------------------------------
# Line numbers + no script text in the error
# ---------------------------------------------------------------------------


def test_reports_the_first_violation_line() -> None:
    code = "import bpy\nx = 1\nimport os\n"
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    assert str(excinfo.value).startswith("line 3:")


def test_line_number_for_multiline_script() -> None:
    code = "import bpy\n\ncube = bpy.ops.mesh.primitive_cube_add()\n\nbpy.app.handlers.load_post.append(cube)\n"
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    assert str(excinfo.value).startswith("line 5:")


def test_first_violation_wins_when_multiple() -> None:
    code = "import bpy\nimport os\nimport sys\n"
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    message = str(excinfo.value)
    assert message.startswith("line 2:")
    assert "os" in message


def test_error_message_never_contains_script_text() -> None:
    secret = "SECRET_VALUE_9f3a"
    code = f'import bpy\nsecret = "{secret}"\nimport os\n'
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    message = str(excinfo.value)
    assert secret not in message
    assert "import os" not in message
    assert "line 3:" in message


def test_syntax_error_is_rejected_with_line() -> None:
    with pytest.raises(CodeRejected) as excinfo:
        validate_code("import bpy\ndef broken(:\n    pass\n")
    message = str(excinfo.value)
    assert message.startswith("line ")
    assert "syntax error" in message


def test_incomplete_expression_syntax_error() -> None:
    with pytest.raises(CodeRejected) as excinfo:
        validate_code("x = (\n")
    assert "syntax error" in str(excinfo.value)


def test_syntax_error_message_does_not_leak_source_line() -> None:
    with pytest.raises(CodeRejected) as excinfo:
        validate_code('token = "LEAK_ME_NOT"\nif token\n')
    assert "LEAK_ME_NOT" not in str(excinfo.value)


def test_non_string_input_rejected() -> None:
    with pytest.raises(CodeRejected):
        validate_code(None)  # type: ignore[arg-type]


def test_dunder_import_name_is_dunder_or_banned() -> None:
    # __import__ is a banned builtin; it must be rejected either way.
    with pytest.raises(CodeRejected) as excinfo:
        validate_code('__import__("os")')
    assert "__import__" in str(excinfo.value)


def test_dotted_import_inside_function_body_is_found() -> None:
    code = "def helper():\n    import os\n    return os.getcwd()\n"
    with pytest.raises(CodeRejected) as excinfo:
        validate_code(code)
    assert str(excinfo.value).startswith("line 2:")
    assert "os" in str(excinfo.value)
