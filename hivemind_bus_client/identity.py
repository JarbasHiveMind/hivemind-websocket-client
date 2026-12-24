import filecmp
import glob
import hashlib
import json
import os
import re
from copy import deepcopy
from os.path import (basename, commonpath, dirname, isabs, isdir, isfile, join,
                     normpath, realpath, relpath)
from poorman_handshake.asymmetric.utils import export_RSA_key, create_RSA_key
from json_database import JsonConfigXDG, JsonStorage
from ovos_utils.log import LOG
from ovos_utils.xdg_utils import xdg_config_home
from hivemind_bus_client.exceptions import IdentityFileCorrupted
from hivemind_bus_client.util import check_password
from typing import Dict, List, Optional

# one path segment: no separators, and it cannot be "." or ".."
_APP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


_RSA_KEY_NAME = "HiveMindComs.pem"


def _same_key_file(first: str, second: str) -> bool:
    """True for one file, and for a file and its copy."""
    if realpath(first) == realpath(second):
        return True
    try:
        return filecmp.cmp(first, second, shallow=False)
    except OSError:  # no key yet, or the file of another user
        return False


class NodeIdentity:
    """
    A class representing a node's identity within a HiveMind network.

    Attributes:
        IDENTITY_FILE (JsonConfigXDG): A configuration file containing the node's identity information.
    """

    #: Class-level default so the flag has a value even on an instance built
    #: without ``__init__``. False is the safe direction: it means "this is
    #: not the unnamed shared path", so ``save()`` behaves as it always did.
    #: The constructor sets it True only for the one case that must refuse.
    refuses_to_create_shared = False

    #: None on an instance built without ``__init__``, like an unnamed identity.
    app_name: Optional[str] = None

    #: True when a named application reads the shared file because it has no
    #: file of its own yet
    uses_shared_fallback = False

    #: True from the move to an own file until its first save
    _announce_own_file = False

    #: The access key that had a shared Noise key, and the path of that key
    _left_noise_key = (None, None)

    def __init__(self, identity_file: Optional[str] = None,
                 app_name: Optional[str] = None,
                 shared_fallback: bool = True):
        """
        Initialize the NodeIdentity instance with an optional identity file.

        Args:
            identity_file (Optional[str]): Path to a custom identity file (default: None, uses default configuration).
            app_name (Optional[str]): Name of the application that owns this
                identity. The identity is kept in
                ``~/.config/hivemind/<app_name>/_identity.json``, so two
                applications of one user are two nodes (HIVEMIND-CRYPTO-1 §2).
                Without it the shared ``~/.config/hivemind/_identity.json`` is used.
            shared_fallback (bool): With ``app_name``, when the application
                has no identity file yet and the shared
                ``~/.config/hivemind/_identity.json`` exists, use the shared
                file and log a warning. A deployment provisioned with
                ``hivemind-client set-identity`` keeps working after the
                application names itself. Pass ``False`` for a write that
                must land in the application's own file. The shared file is
                never created by this path. ``save()`` and ``create_keys()``
                give the application its own file, with the shared values.

        Raises:
            ValueError: ``app_name`` is not one plain path segment, or both
                ``identity_file`` and ``app_name`` are given.
        """
        if app_name is not None:
            if identity_file is not None:
                raise ValueError("pass identity_file or app_name, not both")
            if not _APP_NAME.fullmatch(app_name):
                raise ValueError(f"app_name must be letters, digits, '.', '_' or '-', "
                                 f"start with a letter or digit, and be at most 64 "
                                 f"characters: {app_name!r}")
        self.app_name = app_name
        # an empty store is falsy, so test explicitly: a caller that passes
        # its own (still empty) file must not silently get the default one
        if identity_file is None:
            subfolder = join("hivemind", app_name) if app_name else "hivemind"
            # JsonConfigXDG binds its xdg_folder default at import time, so
            # read XDG_CONFIG_HOME here, at construction
            config_home = str(xdg_config_home())
            identity_file = JsonConfigXDG("_identity", subfolder=subfolder,
                                          xdg_folder=config_home)
            if app_name and shared_fallback and not isfile(identity_file.path):
                shared = JsonConfigXDG("_identity", subfolder="hivemind",
                                       xdg_folder=config_home)
                if isfile(shared.path):
                    LOG.warning(
                        f"{app_name!r} has no identity file at {identity_file.path} "
                        f"and reads the shared {shared.path}. HIVEMIND-CRYPTO-1 §2 "
                        f"wants one identity per application: run "
                        f"'hivemind-client --app {app_name} set-identity ...' "
                        f"to give it one")
                    identity_file = shared
                    self.uses_shared_fallback = True
            elif not app_name:
                # HIVEMIND-CRYPTO-1 §2: an implementation that stores
                # identities for its caller MUST locate them per application
                # and MUST NOT default to a location shared by every
                # application of the same user. The shared file is still READ
                # when a deployer has provisioned one, because that is the
                # explicit provisioning choice §2 allows, but a new one is
                # never created here.
                if isfile(identity_file.path):
                    LOG.warning(
                        f"reading the shared {identity_file.path} because no "
                        f"app_name was given. Every application of this user "
                        f"then presents one identifier and one static key, "
                        f"which HIVEMIND-CRYPTO-1 §2 forbids. Pass "
                        f"app_name=\"<your-app>\" to give this application "
                        f"its own identity")
                else:
                    self.refuses_to_create_shared = True
                    LOG.warning(
                        f"no app_name was given and no shared identity exists "
                        f"at {identity_file.path}. None will be created: "
                        f"HIVEMIND-CRYPTO-1 §2 forbids defaulting to a "
                        f"location shared by every application of this user. "
                        f"Pass app_name=\"<your-app>\", or provision the "
                        f"shared file deliberately with "
                        f"'hivemind-client --shared set-identity ...'")
        self.IDENTITY_FILE = identity_file
        self._assert_identity_readable()
        self._note_shared_values()

    def _note_shared_values(self) -> None:
        """Remember what an application read from the shared file."""
        if self.uses_shared_fallback:
            self._shared_noise_key = self.noise_key
            self._loaded = deepcopy(dict(self.IDENTITY_FILE))

    def _assert_identity_readable(self):
        """Refuse to start with an identity file that exists but did not load.

        JsonStorage fails open: if the file is truncated or otherwise
        unparseable it logs the error and leaves the dict empty. Every
        property below would then fall back to a default, the node would
        call itself "unnamed-node", and because the Noise static key path
        is derived from the name it would generate a brand new static key.
        To every peer that pinned the old key the node then looks like an
        impostor. A node that cannot read its own identity must stop, not
        come up as a different node.
        """
        path = self.IDENTITY_FILE.path
        if not path or not isfile(path) or self.IDENTITY_FILE:
            return
        # ask json itself, not a string comparison: a zero byte file is the
        # likeliest corruption of all (a non atomic write truncates first,
        # then a power cut lands there) and an empty string would pass any
        # "looks like {}" test, while a hand written or templated "{ }" is
        # perfectly valid and must boot
        with open(path, encoding="utf-8") as f:
            raw = f.read()
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise IdentityFileCorrupted(
                f"identity file {path} exists but could not be parsed. "
                "Refusing to mint a new identity — restore it from a backup "
                "or delete it to start over as a new node.")

    @property
    def name(self) -> str:
        """Human-readable label for the node.

        The name is not guaranteed to be unique and can describe functionality, brand, capabilities, or other attributes.
        """
        if not self.IDENTITY_FILE.get("name") and self.IDENTITY_FILE.get("key"):
            self.IDENTITY_FILE["name"] = basename(self.IDENTITY_FILE["key"])
        return self.IDENTITY_FILE.get("name") or "unnamed-node"

    @name.setter
    def name(self, val: str):
        """Set the name of the node."""
        self.IDENTITY_FILE["name"] = val

    @property
    def public_key(self) -> Optional[str]:
        """Public RSA key for the node."""
        return self.IDENTITY_FILE.get("public_key")

    @public_key.setter
    def public_key(self, val: str):
        """Set the public RSA key for the node."""
        self.IDENTITY_FILE["public_key"] = val

    def _resolve_key_path(self, stored: Optional[str], default_name: str) -> str:
        """
        Resolve a key file path recorded in the identity file.

        Key paths are kept next to the identity file so that an identity stays
        usable when the same file is read under a different HOME. An identity
        generated in one container records an absolute path; copied into another
        image whose user differs, that path points into a home the process
        cannot write, and the key is silently regenerated there - surfacing as a
        bare ``PermissionError`` from ``os.makedirs`` rather than anything about
        identities.

        Absolute paths already in existing identity files are still honoured
        whenever they can actually be used, so nothing that works today changes.

        Args:
            stored: The path recorded in the identity file, if any.
            default_name: File name to use when nothing is recorded.

        Returns:
            str: An absolute path to the key file.
        """
        base = dirname(self.IDENTITY_FILE.path)
        if not stored:
            return join(base, default_name)
        if not isabs(stored):
            return normpath(join(base, stored))
        if isfile(stored):
            return stored
        # honour it when it could still be created: walk up to the nearest
        # directory that exists and ask whether we may write there, so a
        # deliberate custom location is not second-guessed just because its
        # parent has not been made yet
        probe = dirname(stored) or base
        while probe and not isdir(probe):
            parent = dirname(probe)
            if parent == probe:
                break
            probe = parent
        if isdir(probe) and os.access(probe, os.W_OK):
            return stored
        resolved = join(base, basename(stored))
        LOG.warning(f"identity records a key path that cannot be used here: "
                    f"{stored} - falling back to {resolved}. This usually means "
                    f"the identity file was generated under a different user.")
        return resolved

    @property
    def private_key(self) -> str:
        """Path to the private RSA PEM file that proves the node's identity."""
        return self._resolve_key_path(self.IDENTITY_FILE.get("secret_key"),
                                      f"{self.name}.pem")

    @private_key.setter
    def private_key(self, val: str):
        """Set the path to the private RSA PEM file for the node."""
        self.IDENTITY_FILE["secret_key"] = val

    @property
    def password(self) -> Optional[str]:
        """Password that derives the session AES key in the non-RSA handshake."""
        return self.IDENTITY_FILE.get("password")

    @password.setter
    def password(self, val: str):
        """Set the password for the node."""
        check_password(val)
        self.IDENTITY_FILE["password"] = val

    def _password_on_disk(self) -> Optional[str]:
        """The password in the identity file, without unsaved changes."""
        return JsonStorage(self.IDENTITY_FILE.path).get("password")

    @property
    def access_key(self) -> Optional[str]:
        """Access key for the node."""
        return self.IDENTITY_FILE.get("access_key")

    @access_key.setter
    def access_key(self, val: str):
        """Set the access key for the node."""
        if val and val != self.access_key:
            self._choose_noise_key(val)
        self.IDENTITY_FILE["access_key"] = val

    @property
    def site_id(self) -> Optional[str]:
        """Site ID for the node."""
        return self.IDENTITY_FILE.get("site_id")

    @site_id.setter
    def site_id(self, val: str):
        """Set the site ID for the node."""
        self.IDENTITY_FILE["site_id"] = val

    @property
    def default_master(self) -> Optional[str]:
        """Host for default master of the node."""
        return self.IDENTITY_FILE.get("default_master")

    @default_master.setter
    def default_master(self, val: str):
        """Set the host for the default master of the node."""
        self.IDENTITY_FILE["default_master"] = val

    @property
    def default_port(self) -> Optional[int]:
        """Default port for the node."""
        return self.IDENTITY_FILE.get("default_port")

    @default_port.setter
    def default_port(self, val: int):
        """Set the default port for the node."""
        self.IDENTITY_FILE["default_port"] = val

    @property
    def noise_key(self) -> str:
        """
        Get or set the path to the static X25519 private key used by the
        protocol-v3 Noise handshake (HIVEMIND-CRYPTO-1 §2/§3.4).

        The key is generated and persisted on first use; it must survive
        restarts so key pinning survives reconnection.

        Returns:
            str: The path to the Noise static key file.
        """
        return self._resolve_key_path(self.IDENTITY_FILE.get("noise_key"),
                                      f"{self.name}_noise.key")

    @noise_key.setter
    def noise_key(self, val: str):
        """Set the path to the Noise static X25519 private key file."""
        self.IDENTITY_FILE["noise_key"] = val

    @property
    def pinned_noise_keys(self) -> Dict[str, str]:
        """TOFU-pinned Noise static public keys, node_id → hex pubkey.

        On the first completed XXpsk2 handshake with a peer the learned
        static key is pinned against the peer's node id; on every later
        handshake a mismatch is a fatal authentication failure
        (HIVEMIND-CRYPTO-1 §3.4.5).
        """
        return self.IDENTITY_FILE.get("pinned_noise_keys") or {}

    @property
    def node_id_pins(self) -> Dict[str, str]:
        """The pins stored under a server ``node_id``, not under host:port.

        The HTTP client and older async clients make them. The identity file
        does not record which address such a pin belongs to.
        """
        return {pin_id: key for pin_id, key in self.pinned_noise_keys.items()
                if not (pin_id.isprintable() and re.fullmatch(r"\S+:\d+", pin_id))}

    def get_pinned_noise_key(self, node_id: str) -> Optional[str]:
        """Return the pinned Noise static public key for a node id, if any."""
        return self.pinned_noise_keys.get(node_id)

    def pin_noise_key(self, node_id: str, pubkey: str) -> None:
        """Pin (or re-assert) a peer's Noise static public key.

        Args:
            node_id: The peer's node identifier.
            pubkey: Hex-encoded X25519 static public key.
        """
        keys = self.pinned_noise_keys
        keys[node_id] = pubkey
        self._save_pins(keys)

    def forget_noise_key(self, node_id: str) -> bool:
        """Drop the pinned Noise static key for a node id.

        Needed when the peer legitimately changed its static key, which
        happens whenever a master is reinstalled or restored from a backup.
        Without this the node refuses every later handshake with that peer.

        Args:
            node_id: The peer's node identifier.

        Returns:
            bool: True if a pin was removed, False if there was none.
        """
        keys = self.pinned_noise_keys
        if node_id not in keys:
            return False
        keys.pop(node_id)
        self._save_pins(keys)
        return True

    def _save_pins(self, keys: Dict[str, str]) -> None:
        self.IDENTITY_FILE["pinned_noise_keys"] = keys
        if not self.uses_shared_fallback:
            self.save()
            return
        # A pin belongs to the server, so it stays in the shared file. The
        # unsaved changes of this application must not go there with it.
        shared = JsonStorage(self.IDENTITY_FILE.path)
        shared["pinned_noise_keys"] = keys
        shared.store()
        self._loaded["pinned_noise_keys"] = dict(keys)

    @property
    def trusted_keys(self) -> Dict[str, str]:
        """Get the trusted keys mapping (alias → public key).

        Trusted keys are used to verify the identity of peers in
        PROPAGATE and INTERCOM message handling.  Only
        messages from peers whose public key is in this mapping will
        be accepted for bus injection.

        Returns:
            Dict[str, str]: Mapping of human-friendly alias to public key string.
        """
        return self.IDENTITY_FILE.get("trusted_keys") or {}

    @trusted_keys.setter
    def trusted_keys(self, val: Dict[str, str]) -> None:
        """Replace the entire trusted keys mapping.

        Args:
            val: New alias → public key mapping.
        """
        self.IDENTITY_FILE["trusted_keys"] = dict(val)

    def add_trusted_key(self, alias: str, pubkey: str) -> bool:
        """Add a public key to the trusted keys mapping.

        Args:
            alias: Human-friendly name for the peer (e.g. "living-room-hub").
            pubkey: The public key string to trust.

        Returns:
            True if the key was added, False if the alias already exists.
        """
        keys = self.trusted_keys
        if alias in keys:
            return False
        keys[alias] = pubkey
        self.IDENTITY_FILE["trusted_keys"] = keys
        return True

    def remove_trusted_key(self, alias: str) -> bool:
        """Remove a trusted key by its alias.

        Args:
            alias: The alias to remove.

        Returns:
            True if the key was removed, False if the alias was not found.
        """
        keys = self.trusted_keys
        if alias not in keys:
            return False
        del keys[alias]
        self.IDENTITY_FILE["trusted_keys"] = keys
        return True

    def is_trusted_key(self, pubkey: str) -> bool:
        """Check whether a public key is in the trusted keys mapping.

        Args:
            pubkey: The public key string to check.

        Returns:
            True if the key is trusted.
        """
        return pubkey in self.trusted_keys.values()

    def get_trusted_alias(self, pubkey: str) -> Optional[str]:
        """Look up the alias for a trusted public key.

        Args:
            pubkey: The public key string to look up.

        Returns:
            The alias if found, None otherwise.
        """
        for alias, key in self.trusted_keys.items():
            if key == pubkey:
                return alias
        return None

    def save(self) -> None:
        """
        Save the current node identity to the identity file.

        An application that reads the shared file gets its own file.

        Raises:
            ValueError: this identity has no ``app_name`` and no shared file
                exists. Creating one here is what HIVEMIND-CRYPTO-1 §2
                forbids, and a silent no-op would let a caller believe its
                credentials were stored.
        """
        self._refuse_if_it_would_create_the_shared_file("create")
        self._leave_shared_file()
        self.IDENTITY_FILE.store()
        if self._announce_own_file:
            self._announce_own_file = False
            LOG.warning(
                f"{self.app_name!r} now has its own identity in "
                f"{self.IDENTITY_FILE.path}. A change of the shared identity no "
                f"longer reaches it: change it with "
                f"'hivemind-client --app {self.app_name} set-identity ...'")

    def _leave_shared_file(self) -> None:
        """Move an application that reads the shared file to its own file.

        The unsaved changes move too. When the application got its own file in
        the meantime, that file is newer than the shared values of this object
        and only the changes go there.
        """
        if not self.uses_shared_fallback:
            return
        shared, loaded = self.IDENTITY_FILE, self._loaded
        changed = [field for field in {**loaded, **shared}
                   if shared.get(field) != loaded.get(field)]
        private_key = self.private_key
        own = NodeIdentity(app_name=self.app_name, shared_fallback=False)
        if isfile(own.IDENTITY_FILE.path):
            if "access_key" in changed:
                own.access_key = shared.get("access_key")
            for field in changed:
                if field in shared:
                    own.IDENTITY_FILE[field] = shared[field]
                else:
                    own.IDENTITY_FILE.pop(field, None)
        else:
            own.IDENTITY_FILE.update(shared)
            if "noise_key" not in changed:
                own.IDENTITY_FILE.pop("noise_key", None)
                if "access_key" not in changed:
                    # a server accepts one Noise key for each access key
                    own.noise_key = own._portable(self._shared_noise_key)
            if isfile(private_key):
                # a copy: new keys for the shared identity replace that file
                with open(private_key, "rb") as source:
                    export_RSA_key(source.read(), join(
                        dirname(own.IDENTITY_FILE.path), _RSA_KEY_NAME))
                own.private_key = _RSA_KEY_NAME
            self._announce_own_file = True
        self.IDENTITY_FILE = own.IDENTITY_FILE
        self.uses_shared_fallback = False

    def _choose_noise_key(self, access_key: str) -> None:
        """Give an application its own Noise key for a new ``access_key``.

        HIVEMIND-CRYPTO-1 §2: two nodes must not present one static key. A
        Noise key that no other identity has stays as it is.
        """
        if not self.app_name or self.uses_shared_fallback:
            return
        left, noise_key = self._left_noise_key
        if noise_key and access_key == left:
            # the server knows that access key with that Noise key
            self.noise_key = self._portable(noise_key)
            return
        noise_key = self.noise_key
        sharing = [other for other in self._other_identities()
                   if _same_key_file(noise_key, other.noise_key)]
        if not sharing or access_key in [other.access_key for other in sharing]:
            return
        self._left_noise_key = self.access_key, noise_key
        # not the default name: a copy of the shared key can have that name
        digest = hashlib.sha256(access_key.encode("utf-8")).hexdigest()[:16]
        self.noise_key = f"{self.name}_{digest}_noise.key"

    def _other_identities(self) -> List["NodeIdentity"]:
        """The shared identity and those of the other applications."""
        own = self.IDENTITY_FILE.path
        folder = dirname(dirname(own))
        others = []
        for path in [join(folder, "_identity.json"),
                     *glob.glob(join(glob.escape(folder), "*", "_identity.json"))]:
            if path == own or not isfile(path):
                continue
            try:
                others.append(NodeIdentity(identity_file=JsonStorage(path)))
            except (IdentityFileCorrupted, OSError):
                LOG.warning(f"cannot compare the Noise key with that of {path}")
        return others

    def _portable(self, key_path: str) -> str:
        """``key_path`` from the folder of this identity, if it is near it.

        The folders of the applications are in the shared folder, so a copy
        of that folder keeps the path right.
        """
        base = dirname(self.IDENTITY_FILE.path)
        if commonpath([key_path, dirname(base)]) != dirname(base):
            return key_path
        return relpath(key_path, base)

    def _refuse_if_it_would_create_the_shared_file(self, verb: str) -> None:
        """Refuse a write that would put this node in the shared location.

        Used by both ``save()`` and ``create_keys()``. create_keys writes a
        private key PEM into the identity file's directory BEFORE anything is
        stored, so guarding only save() left an orphan key, and the created
        directory, in the shared path a refused save then declined to use.
        """
        if self.refuses_to_create_shared and not isfile(self.IDENTITY_FILE.path):
            raise ValueError(
                f"refusing to {verb} the shared {self.IDENTITY_FILE.path}: "
                f"HIVEMIND-CRYPTO-1 §2 forbids an identity location shared by "
                f"every application of this user. Give this application a "
                f"name, NodeIdentity(app_name=\"<your-app>\") or "
                f"'hivemind-client --app <your-app> set-identity ...', or "
                f"provision the shared file deliberately with "
                f"'hivemind-client --shared set-identity ...'")

    def reload(self) -> None:
        """
        Reload the node identity from the identity file.
        """
        self.IDENTITY_FILE.reload()
        self._note_shared_values()

    def _copy_from(self, other: "NodeIdentity") -> None:
        """Take over all that ``other`` needs to connect, but not its RSA pair.

        That includes the Noise key: a server accepts one Noise key for each
        access key. The caller saves the identity file.

        Raises:
            FileNotFoundError: ``other`` has an access key and no Noise key.
        """
        noise_key, content = other.noise_key, None
        if isfile(noise_key) or other.access_key:
            with open(noise_key, "rb") as source:
                content = source.read()
        self.IDENTITY_FILE.update({
            field: value for field, value in other.IDENTITY_FILE.items()
            if field not in ("public_key", "secret_key")})
        if content is not None and noise_key != self.noise_key:
            os.makedirs(dirname(self.noise_key), exist_ok=True)
            with os.fdopen(os.open(
                    self.noise_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                    0o600), "wb") as copy:
                copy.write(content)

    def create_keys(self) -> None:
        """
        Generate a new RSA key pair (public and private) and store them in the identity file.

        This method generates a new private key, stores it in a PEM file, and updates the node's public and private keys
        in the identity file.
        """
        self._refuse_if_it_would_create_the_shared_file(
            "write a private key beside")
        self._leave_shared_file()
        pub, secret = create_RSA_key()
        export_RSA_key(secret, join(dirname(self.IDENTITY_FILE.path), _RSA_KEY_NAME))
        # recorded relative to the identity file: an absolute path here is what
        # makes an identity unusable once the file moves to another user's home
        self.private_key = _RSA_KEY_NAME
        self.public_key = pub


def shared_identity_for(owner: str) -> "NodeIdentity":
    """The shared identity for a client built without ``identity=``.

    HIVEMIND-CRYPTO-1 §2: two applications of one user MUST NOT present the
    same identifier or static key pair. A client that is given no identity
    can only fall back to the shared ``~/.config/hivemind/_identity.json``,
    so every such client on the box presents one identifier and one Noise
    static key, whatever access key it connects with. This keeps that
    fallback, so no caller breaks, and says so in the log with the fix.
    """
    LOG.warning(
        f"{owner} was built without identity= and uses the shared "
        f"~/.config/hivemind/_identity.json. Every application of this user "
        f"then presents one identifier and one static key, which "
        f"HIVEMIND-CRYPTO-1 §2 forbids. Pass "
        f"identity=NodeIdentity(app_name=\"<your-app>\")")
    return NodeIdentity()
