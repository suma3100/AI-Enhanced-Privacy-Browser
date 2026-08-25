# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

from PyInstaller.utils.hooks import collect_all


# ---------------------------------------------------------
# Paths
# ---------------------------------------------------------

# This spec lives in:
#
#   <project>\build\phishing-runtime\
#
# SPECPATH therefore points to build\phishing-runtime.
PROJECT_ROOT = (
    Path(SPECPATH)
    .resolve()
    .parents[1]
)

RUNTIME_ENTRY = (
    PROJECT_ROOT
    / "ml"
    / "runtime"
    / "phishing_runtime_entry.py"
)

TRAINING_DIR = (
    PROJECT_ROOT
    / "ml"
    / "training"
)

RUNTIME_DIR = (
    PROJECT_ROOT
    / "ml"
    / "runtime"
)

DEEP_LEARNING_DIR = (
    PROJECT_ROOT
    / "ml"
    / "deep_learning"
)


# ---------------------------------------------------------
# Production data files
# ---------------------------------------------------------

datas = [
    # Random Forest V2
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "v2"
            / "phishing_model_v2.joblib"
        ),
        "ml/models/v2",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "v2"
            / "feature_names_v2.json"
        ),
        "ml/models/v2",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "v2"
            / "thresholds_v2.json"
        ),
        "ml/models/v2",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "v2"
            / "model_metadata_v2.json"
        ),
        "ml/models/v2",
    ),

    # BiLSTM V1 production artifacts only
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "dl-v1"
            / "phishing_bilstm_v1.onnx"
        ),
        "ml/models/dl-v1",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "dl-v1"
            / "char_vocabulary_v1.json"
        ),
        "ml/models/dl-v1",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "models"
            / "dl-v1"
            / "fusion_policy_selected_v1.json"
        ),
        "ml/models/dl-v1",
    ),

    # Local phishing feeds
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "data"
            / "raw"
            / "phishing"
            / "phishtank_verified.csv"
        ),
        "ml/data/raw/phishing",
    ),
    (
        str(
            PROJECT_ROOT
            / "ml"
            / "data"
            / "raw"
            / "phishing"
            / "openphish_feed.txt"
        ),
        "ml/data/raw/phishing",
    ),
]


binaries = []
hiddenimports = [
    # Imported dynamically by phishing_detector_v2.py
    "domain_utils_v2",
    "url_features_v2",
]


# ---------------------------------------------------------
# tldextract
# ---------------------------------------------------------

tmp_ret = collect_all(
    "tldextract"
)

datas += tmp_ret[0]
binaries += tmp_ret[1]
hiddenimports += tmp_ret[2]

# ---------------------------------------------------------
# Scikit-learn / SciPy
#
# Required by the serialized calibrated Random Forest V2
# model. These dependencies are referenced through the
# Joblib artifact and therefore cannot be discovered
# reliably from static imports alone.
# ---------------------------------------------------------

tmp_ret = collect_all(
    "sklearn"
)

datas += tmp_ret[0]
binaries += tmp_ret[1]
hiddenimports += tmp_ret[2]


tmp_ret = collect_all(
    "scipy"
)

datas += tmp_ret[0]
binaries += tmp_ret[1]
hiddenimports += tmp_ret[2]
# ---------------------------------------------------------
# ONNX Runtime CPU
# ---------------------------------------------------------

tmp_ret = collect_all(
    "onnxruntime"
)

datas += tmp_ret[0]
binaries += tmp_ret[1]
hiddenimports += tmp_ret[2]


# ---------------------------------------------------------
# Analysis
# ---------------------------------------------------------

a = Analysis(
    [
        str(RUNTIME_ENTRY)
    ],

    pathex=[
        str(TRAINING_DIR),
        str(RUNTIME_DIR),
        str(DEEP_LEARNING_DIR),
    ],

    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,

    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],

    # PyTorch is training-only.
    excludes=[
        "torch",
        "torchvision",
        "torchaudio",
    ],

    noarchive=False,
    optimize=0,
)


pyz = PYZ(
    a.pure
)


exe = EXE(
    pyz,
    a.scripts,
    [],

    exclude_binaries=True,

    name="SecureSpherePhishingRuntime",

    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,

    console=True,

    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)


coll = COLLECT(
    exe,
    a.binaries,
    a.datas,

    strip=False,
    upx=True,
    upx_exclude=[],

    name="SecureSpherePhishingRuntime",
)