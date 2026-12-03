"""Default unvalidated five-class research bundle.

These trusted local pickle artifacts are pinned to the experiment's hashes.
The 76 matching column names do not establish extractor equivalence.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
from xgboost import XGBClassifier

from app.utils.runtime_paths import get_model_directory


CLASSES = ['Benign', 'DoS', 'DDoS', 'Brute Force', 'Reconnaissance']
MODEL_SHA256 = '570b4444c97848bcda399b8c97d944c7de032d46049edd55b4da781c3f1df334'
PREPROCESSOR_SHA256 = 'c78f5f0f5bdbc2e0593832d4433a3da2aabddf2593622c6b81ad378d495d4b09'


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


class OrderedLabels:
    """Map fixed experiment class indices without sorting the labels."""
    classes_ = np.asarray(CLASSES)

    def inverse_transform(self, values):
        indices = np.asarray(values)
        if not np.issubdtype(indices.dtype, np.integer) or np.any(indices < 0) or np.any(indices >= len(CLASSES)):
            raise ValueError('Five-class model returned an invalid class index')
        return self.classes_[indices]


def load_five_class_bundle():
    root = get_model_directory() / 'exploratory_five_class'
    model_path = root / 'selected_adaptive.ubj'
    prep_path = root / 'preprocessor.joblib'
    for path, expected in ((model_path, MODEL_SHA256), (prep_path, PREPROCESSOR_SHA256)):
        if not path.is_file() or digest(path) != expected:
            raise ValueError(f'Five-class research artifact missing or SHA-256 mismatch: {path}')
    # The tree model uses XGBoost native format; the pinned preprocessor is
    # a trusted local pickle artifact and must not be replaced from untrusted sources.
    model = XGBClassifier()
    model.load_model(model_path)
    prep = joblib.load(prep_path)
    features = prep.get('feature_order')
    if (not isinstance(features, list) or len(features) != 76 or len(set(features)) != 76
            or model.n_features_in_ != 76 or not np.array_equal(model.classes_, np.arange(5))):
        raise ValueError('Five-class model, class order, or feature schema does not match its experiment')
    if any(getattr(prep.get(name), 'n_features_in_', None) != 76 for name in ('imputer', 'scaler')):
        raise ValueError('Five-class research preprocessing schema is invalid')
    return {
        'model': model, 'imputer': prep['imputer'], 'scaler': prep['scaler'],
        'label_encoder': OrderedLabels(), 'features': list(features), 'classes': list(CLASSES),
        'model_info': {
            'id': 'exploratory-five-class-xgboost-adaptive', 'status': 'experimental_unvalidated',
            'classes': list(CLASSES), 'feature_count': 76, 'model_sha256': MODEL_SHA256,
            'preprocessor_sha256': PREPROCESSOR_SHA256,
            'limitations': ('Unverified flow labels, known training extractor defects, shared captures '
                            'across splits, and unvalidated runtime extraction. Predictions are research '
                            'outputs; feature names alone do not prove equivalence.'),
        },
    }
