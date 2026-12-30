from enum import StrEnum


class MessageCategory(StrEnum):
    KEEP = "Keep"
    EXPIRED_UTILITY = "Expired_Utility"
    SOCIAL_NOISE = "Social_Noise"
    SPAM = "Spam"
