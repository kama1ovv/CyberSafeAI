from functools import lru_cache
from pathlib import Path
from threading import Lock

from .checks import MAX_EMAIL_LENGTH, read_gray_image

_ocr_lock = Lock()


@lru_cache(maxsize=1)
def _engine():
    import rapidocr

    models = Path(rapidocr.__file__).parent / "models"
    detection = models / "PP-OCRv6_det_small.onnx"
    recognition = Path(__file__).with_name("ocr_models") / "cyrillic_PP-OCRv5_rec_mobile.onnx"
    if not detection.is_file() or not recognition.is_file():
        raise RuntimeError("Bundled OCR weights are missing")
    return rapidocr.RapidOCR(params={
        # A short crop of one message should not be enlarged to thousands of pixels.
        "Det.limit_type": "max", "Det.limit_side_len": 1920,
        "Det.model_path": str(detection), "Rec.model_path": str(recognition),
        "Rec.lang_type": rapidocr.LangRec.CYRILLIC, "Rec.ocr_version": rapidocr.OCRVersion.PPOCRV5,
        "Rec.model_type": rapidocr.ModelType.MOBILE,
        "EngineConfig.onnxruntime.intra_op_num_threads": 2,
        "EngineConfig.onnxruntime.inter_op_num_threads": 1,
        "Global.use_cls": False, "Global.log_level": "error",
    })


def read_screenshot(image_bytes):
    image = read_gray_image(image_bytes)
    image.thumbnail((2000, 2000))
    if not _ocr_lock.acquire(timeout=5):
        raise ValueError("Распознавание занято. Повторите попытку или вставьте текст сообщения.")
    try:
        import numpy as np

        result = _engine()(np.asarray(image.convert("RGB")))
    except Exception as exc:
        raise ValueError("Не удалось распознать скриншот. Вставьте текст сообщения вручную.") from exc
    finally:
        _ocr_lock.release()
    text = "\n".join(result.txts or ()).strip()
    if sum(character.isalnum() for character in text) < 3:
        raise ValueError("Текст не найден. Загрузите чёткий скриншот или вставьте текст сообщения.")
    return text[:MAX_EMAIL_LENGTH]
