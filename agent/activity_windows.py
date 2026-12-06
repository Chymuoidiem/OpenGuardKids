"""Windows foreground/idle adapters. No keys, titles, paths or content are logged."""
import _ogk_rust

TRUSTED_OWNERS = frozenset({
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
})


def trusted_roots():
    """Locations a Standard User cannot write: Windows and the interpreter hosting the agent."""
    return _ogk_rust.act_trusted_roots()


def image_owner(path):
    return _ogk_rust.act_image_owner(path)


def protected_image(path, roots=None, owner=None):
    """True only for an administrator-owned image below Windows or the agent's interpreter."""
    return _ogk_rust.act_protected_image(path, roots, image_owner if owner is None else owner)


def image_path(handle):
    return _ogk_rust.act_image_path(handle)


def elapsed_clock():
    return _ogk_rust.act_elapsed_clock()


def awake_clock():
    return _ogk_rust.act_awake_clock()


def tray_sample():
    return _ogk_rust.act_tray_sample()


class Identity:
    def __init__(self):
        _ogk_rust.act_identity_init(self)

    @staticmethod
    def user_sid(handle):
        return _ogk_rust.act_identity_user_sid(handle)

    def sample(self, value, session, expected_sid=None):
        return _ogk_rust.act_identity_sample(self, value, session, expected_sid)

    def is_protected(self, path, identity):
        return _ogk_rust.act_identity_is_protected(self, path, identity)

    def candidates(self, session, sid):
        return _ogk_rust.act_identity_candidates(self, session, sid)

    def close(self):
        return _ogk_rust.act_identity_close(self)

    def block_group(self, sample, session):
        """Use the same kernel handle for final validation and termination."""
        return _ogk_rust.act_identity_block_group(self, sample, session)
