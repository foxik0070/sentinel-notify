"""Configuration: a small INI file. An unknown name is an error, so a typing mistake does not go unnoticed."""
import configparser
import ipaddress
import os
from dataclasses import dataclass, field

DEFAULT_PATH = "/etc/sentinel-notify/notify.conf"
# Whole numbers: name -> (lowest, highest).
NUMBERS = {"port": (1, 65535), "pairing_ttl": (60, 600), "max_sources": (1, 100000), "max_connections": (1, 4000),
           "source_queue_mb": (0, 100000), "auto_backups": (0, 365), "metrics_port": (0, 65535)}
KEYS = ("listen", "trusted_proxies", "data_dir", *NUMBERS)


class ConfigError(Exception):
    denied = False          # the file exists, but this user may not read it


@dataclass
class Config:
    listen: str = "127.0.0.1"
    port: int = 5058
    trusted_proxies: list = field(default_factory=lambda: [ipaddress.ip_network("127.0.0.1/32"),
                                                           ipaddress.ip_network("::1/128")])
    data_dir: str = "/var/lib/sentinel-notify"
    pairing_ttl: int = 600
    max_sources: int = 50
    max_connections: int = 400
    source_queue_mb: int = 200
    auto_backups: int = 3
    metrics_port: int = 0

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
        error = ConfigError(f"{path}: {e}")
        error.denied = isinstance(e, PermissionError)
        raise error from None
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
        for name in NUMBERS:
            if name in values:
                setattr(cfg, name, int(values[name]))
        if "trusted_proxies" in values:
            cfg.trusted_proxies = [ipaddress.ip_network(p.strip()) for p in values["trusted_proxies"].split(",") if p.strip()]
    except ValueError as e:
        raise ConfigError(f"{path}: {e}") from None
    if ipaddress.ip_address(cfg.listen).is_global:
        raise ConfigError(f"{path}: listen must not be a public address, the service has no TLS: listen on a private "
                          "or loopback address behind a proxy")
    for name, (low, high) in NUMBERS.items():
        if name in values and not low <= getattr(cfg, name) <= high:
            raise ConfigError(f"{path}: {name} must be {low} to {high}")
    if any(n.prefixlen == 0 for n in cfg.trusted_proxies):
        raise ConfigError(f"{path}: trusted_proxies must not hold the whole internet")
    if "data_dir" in values:
        cfg.data_dir = values["data_dir"]
        if not os.path.isabs(cfg.data_dir):
            raise ConfigError(f"{path}: data_dir must be an absolute path")
    return cfg
