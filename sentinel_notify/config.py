"""Configuration: a small INI file. An unknown name is an error, so a typing mistake does not go unnoticed."""
import configparser
import ipaddress
import os
from dataclasses import dataclass, field

DEFAULT_PATH = "/etc/sentinel-notify/notify.conf"
KEYS = ("listen", "port", "trusted_proxies", "data_dir")


class ConfigError(Exception):
    pass


@dataclass
class Config:
    listen: str = "127.0.0.1"
    port: int = 5058
    trusted_proxies: list = field(default_factory=lambda: [ipaddress.ip_network("127.0.0.1/32"),
                                                           ipaddress.ip_network("::1/128")])
    data_dir: str = "/var/lib/sentinel-notify"

    @property
    def database(self):
        return os.path.join(self.data_dir, "notify.db")


def exposed(cfg):
    """Listens beyond this machine in a way worth a warning: on every address, or without a proxy it could mean."""
    address = ipaddress.ip_address(cfg.listen)
    return not address.is_loopback and (address.is_unspecified or all(n.is_loopback for n in cfg.trusted_proxies))


def load(path=None):
    path = path or os.environ.get("SENTINEL_NOTIFY_CONFIG") or DEFAULT_PATH
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
    except (OSError, UnicodeDecodeError, configparser.Error) as e:
        raise ConfigError(f"{path}: {e}") from None
    if parser.sections() != ["notify"]:
        raise ConfigError(f"{path}: exactly one section [notify] is expected")
    values = dict(parser["notify"])
    unknown = sorted(set(values) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown setting {', '.join(unknown)}")
    cfg = Config()
    try:
        if "listen" in values:
            cfg.listen = str(ipaddress.ip_address(values["listen"]))
        if "port" in values:
            cfg.port = int(values["port"])
        if "trusted_proxies" in values:
            cfg.trusted_proxies = [ipaddress.ip_network(p.strip()) for p in values["trusted_proxies"].split(",") if p.strip()]
    except ValueError as e:
        raise ConfigError(f"{path}: {e}") from None
    if ipaddress.ip_address(cfg.listen).is_global:
        raise ConfigError(f"{path}: listen must not be a public address, the service has no TLS: listen on a private "
                          "or loopback address behind a proxy")
    if not 1 <= cfg.port <= 65535:
        raise ConfigError(f"{path}: port must be 1 to 65535")
    if any(n.prefixlen == 0 for n in cfg.trusted_proxies):
        raise ConfigError(f"{path}: trusted_proxies must not hold the whole internet")
    if "data_dir" in values:
        cfg.data_dir = values["data_dir"]
        if not os.path.isabs(cfg.data_dir):
            raise ConfigError(f"{path}: data_dir must be an absolute path")
    return cfg
