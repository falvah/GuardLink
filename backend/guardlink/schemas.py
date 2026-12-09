from datetime import date
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from .security.passwords import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    validate_new_password,
    validate_password_text,
)

Username = Annotated[str, Field(min_length=3, max_length=32, pattern=r"^[\p{L}\p{N}_.-]+$")]


def mailbox_only(value):
    if isinstance(value, str):
        if any(char in value for char in "<>\r\n\x00"):
            raise PydanticCustomError("guardlink_validation", "Введите адрес электронной почты без имени.")
        return value.strip()
    return value


ExistingPassword = Annotated[
    SecretStr, Field(min_length=1, max_length=MAX_PASSWORD_LENGTH), AfterValidator(validate_password_text)
]
NewPassword = Annotated[
    SecretStr,
    Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH),
    AfterValidator(validate_password_text),
]
Description = Annotated[str, StringConstraints(min_length=8, max_length=1000, strip_whitespace=True)]
Email = Annotated[EmailStr, BeforeValidator(mailbox_only), AfterValidator(str.lower), Field(max_length=254)]
ThreatType = Literal["phishing", "malware", "fraud", "other"]
ThreatState = Literal["pending", "confirmed", "rejected"]
Risk = Literal["low", "moderate", "high", "critical"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    @field_validator("*")
    @classmethod
    def storable_text(cls, value):
        if isinstance(value, str) and ("\x00" in value or any(0xD800 <= ord(c) <= 0xDFFF for c in value)):
            raise PydanticCustomError("guardlink_validation", "Недопустимый символ в тексте.")
        return value


class Registration(Input):
    username: Username
    email: Email
    password: NewPassword

    @model_validator(mode="after")
    def password_policy(self):
        validate_new_password(self.password, username=self.username, email=self.email)
        return self


class Credentials(Input):
    email: Email
    password: ExistingPassword


class CredentialsUpdate(Input):
    username: Username | None = None
    current_password: ExistingPassword | None = None
    new_password: NewPassword | None = None

    @model_validator(mode="after")
    def password_pair(self):
        if self.username is None and self.new_password is None:
            raise PydanticCustomError("guardlink_validation", "Укажите имя или новый пароль.")
        if (self.current_password is None) != (self.new_password is None):
            raise PydanticCustomError("guardlink_validation", "Укажите текущий и новый пароль.")
        return self


class CheckInput(Input):
    url: str = Field(min_length=1, max_length=2048)


class ReportInput(Input):
    check_id: UUID
    type: ThreatType
    description: Description


class ManualThreatInput(Input):
    url: str = Field(min_length=1, max_length=2048)
    type: ThreatType
    description: Description


class ModerationInput(Input):
    status: ThreatState
    comment: str = Field(max_length=1000, default="")
    published: StrictBool = False

    @model_validator(mode="after")
    def publication_requires_confirmation(self):
        if self.published and self.status != "confirmed":
            raise PydanticCustomError(
                "guardlink_validation", "Публикация доступна для подтверждённой угрозы."
            )
        return self


class UserAdminInput(Input):
    role: Literal["user", "admin"]
    active: StrictBool


class PageParams(Input):
    page: int = Field(default=1, ge=1, le=10000)
    limit: int = Field(default=12, ge=1, le=100)


class CheckFilters(PageParams):
    q: str = Field(default="", max_length=120)
    risk: Risk | None = None
    start: date | None = None
    end: date | None = None
    sort: Literal["new", "old", "risk"] = "new"

    @model_validator(mode="after")
    def date_range(self):
        if self.start and self.end and self.start > self.end:
            raise PydanticCustomError("guardlink_validation", "Начальная дата должна быть раньше конечной.")
        if self.end and self.end == date.max:
            raise PydanticCustomError("guardlink_validation", "Некорректная конечная дата.")
        return self


class ThreatFilters(PageParams):
    q: str = Field(default="", max_length=120)
    type: ThreatType | None = None
    sort: Literal["new", "old", "detected"] = "new"


class AdminThreatFilters(ThreatFilters):
    status: ThreatState | None = None


class AdminUserFilters(PageParams):
    q: str = Field(default="", max_length=120)
