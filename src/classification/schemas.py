from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.classification.categories import MessageCategory


class ClassificationResult(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    category: MessageCategory
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=500)
    recommend_delete: bool

    @model_validator(mode="after")
    def validate_recommendation(self):
        if (
            self.category == MessageCategory.KEEP
            and self.recommend_delete
        ):
            raise ValueError(
                "Keep messages cannot recommend deletion"
            )

        return self
