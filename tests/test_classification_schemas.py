import pytest
from pydantic import ValidationError

from src.classification.categories import MessageCategory
from src.classification.schemas import ClassificationResult


def test_valid_classification():
    result = ClassificationResult(
        category="Spam",
        confidence=0.95,
        reason="Unsolicited promotional message.",
        recommend_delete=True,
    )

    assert result.category == MessageCategory.SPAM
    assert result.confidence == 0.95
    assert result.recommend_delete is True


@pytest.mark.parametrize(
    "category",
    [
        "Keep",
        "Expired_Utility",
        "Social_Noise",
        "Spam",
    ],
)
def test_all_categories_are_supported(category):
    result = ClassificationResult(
        category=category,
        confidence=0.90,
        reason="Valid classification.",
        recommend_delete=False,
    )

    assert result.category.value == category


@pytest.mark.parametrize("confidence", [-0.1, 1.1, 2, -1])
def test_invalid_confidence_is_rejected(confidence):
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Spam",
            confidence=confidence,
            reason="Invalid confidence.",
            recommend_delete=True,
        )


@pytest.mark.parametrize("confidence", [0.0, 1.0])
def test_confidence_boundaries_are_valid(confidence):
    result = ClassificationResult(
        category="Spam",
        confidence=confidence,
        reason="Boundary confidence.",
        recommend_delete=False,
    )

    assert result.confidence == confidence


def test_empty_reason_is_rejected():
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Spam",
            confidence=0.90,
            reason="   ",
            recommend_delete=True,
        )


def test_missing_required_field_is_rejected():
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Spam",
            confidence=0.90,
            reason="Missing recommendation field.",
        )


def test_unknown_category_is_rejected():
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Unknown",
            confidence=0.90,
            reason="Unknown category.",
            recommend_delete=False,
        )


def test_extra_field_is_rejected():
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Spam",
            confidence=0.90,
            reason="Unexpected field.",
            recommend_delete=True,
            approved=True,
        )


def test_keep_cannot_recommend_deletion():
    with pytest.raises(ValidationError):
        ClassificationResult(
            category="Keep",
            confidence=0.99,
            reason="Important personal message.",
            recommend_delete=True,
        )


def test_keep_can_recommend_no_deletion():
    result = ClassificationResult(
        category="Keep",
        confidence=0.99,
        reason="Important personal message.",
        recommend_delete=False,
    )

    assert result.recommend_delete is False


def test_reason_whitespace_is_stripped():
    result = ClassificationResult(
        category="Spam",
        confidence=0.90,
        reason="  Promotional content.  ",
        recommend_delete=True,
    )

    assert result.reason == "Promotional content."
