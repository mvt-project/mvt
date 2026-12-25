import json
import os
from typing import Optional, Tuple, Type

import yaml
from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

from .folders import user_config_dir

# MVT_CONFIG_FOLDER in the environment relocates the settings file, so that
# a test run or a scripted install never touches the user's own.
MVT_CONFIG_FOLDER = os.environ.get("MVT_CONFIG_FOLDER") or user_config_dir("mvt")
MVT_CONFIG_PATH = os.path.join(MVT_CONFIG_FOLDER, "config.yaml")


class MVTSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MVT_",
        env_nested_delimiter="_",
        extra="ignore",
    )
    # Allow to decided if want to load environment variables
    load_env: bool = Field(True, exclude=True)

    # General settings
    PYPI_UPDATE_URL: str = Field(
        default="https://pypi.org/pypi/mvt/json",
    )
    NETWORK_ACCESS_ALLOWED: bool = True
    NETWORK_TIMEOUT: int = 15

    # Command default settings, all can be specified by MVT_ prefixed environment variables too.
    IOS_BACKUP_PASSWORD: Optional[str] = Field(
        default=None, description="Default password to use to decrypt iOS backups"
    )
    ANDROID_BACKUP_PASSWORD: Optional[str] = Field(
        default=None, description="Default password to use to decrypt Android backups"
    )
    STIX2: Optional[str] = Field(
        default=None,
        description=(
            "List of STIX2 files, or directories searched recursively for them, "
            "separated by the path separator of the system (':' on Linux and "
            "macOS, ';' on Windows)"
        ),
    )
    VT_API_KEY: Optional[str] = Field(
        default=None, description="API key to use for VirusTotal lookups"
    )
    PROFILE: bool = Field(
        default=False, description="Profile the execution of MVT modules"
    )
    HASH_FILES: bool = Field(default=False, description="Should MVT hash output files")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: Type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> Tuple[PydanticBaseSettingsSource, ...]:
        sources: Tuple[PydanticBaseSettingsSource, ...] = (
            YamlConfigSettingsSource(settings_cls, MVT_CONFIG_PATH),
            init_settings,
        )
        # Load env variables only when asked to. initialise() constructs the
        # settings once without them so that what gets written back to
        # config.yaml never includes values taken from the environment.
        # init_settings() returns the keyword arguments passed to the constructor.
        if init_settings().get("load_env", True):
            sources = (env_settings,) + sources
        return sources

    def save_settings(
        self,
    ) -> None:
        """
        Save the current settings to a file.
        """
        if not os.path.isdir(MVT_CONFIG_FOLDER):
            os.makedirs(MVT_CONFIG_FOLDER)

        # Dump the settings to the YAML file
        model_serializable = json.loads(self.model_dump_json(exclude_defaults=True))
        with open(MVT_CONFIG_PATH, "w") as config_file:
            config_file.write(yaml.dump(model_serializable, default_flow_style=False))

    @classmethod
    def initialise(cls) -> "MVTSettings":
        """
        Initialise the settings file.

        We first initialise the settings (without env variable) and then persist
        them to file. This way we can update the config file with the default values.

        Afterwards we load the settings again, this time including the env variables.
        """
        # Construct the settings without env variables so they are not persisted.
        settings = cls(load_env=False)
        settings.save_settings()

        # Load the settings again with any ENV variables.
        settings = cls(load_env=True)
        return settings


settings = MVTSettings.initialise()
