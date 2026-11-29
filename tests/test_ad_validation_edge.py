"""Boundary-exact and special-character tests for AD validators."""

from __future__ import annotations

from winbox.validate import (
    check_ad_username,
    check_dfs_namespace,
    check_domain_fqdn,
    check_gpo_name,
    check_ou_dn,
    check_unc_path,
)


# ─── SAM account name (max 20 chars, alphanumeric + _ . - space) ────────────


class TestSamBoundary:
    def test_exactly_20_chars_valid(self):
        assert check_ad_username("a" * 20) is None

    def test_21_chars_invalid(self):
        assert check_ad_username("a" * 21) is not None

    def test_single_char_valid(self):
        assert check_ad_username("a") is None

    def test_empty_invalid(self):
        assert check_ad_username("") is not None

    def test_unicode_rejected(self):
        assert check_ad_username("jd\u00f6e") is not None

    def test_semicolon_rejected(self):
        assert check_ad_username("user;drop") is not None

    def test_quotes_rejected(self):
        assert check_ad_username("user'name") is not None

    def test_backtick_rejected(self):
        assert check_ad_username("user`name") is not None

    def test_pipe_rejected(self):
        assert check_ad_username("user|admin") is not None

    def test_ampersand_rejected(self):
        assert check_ad_username("user&admin") is not None

    def test_space_valid(self):
        assert check_ad_username("John Doe") is None

    def test_hyphen_underscore_dot_valid(self):
        assert check_ad_username("j.doe-test_1") is None


# ─── GPO name (max 128 chars, alphanumeric + space _ . -) ───────────────────


class TestGpoNameBoundary:
    def test_exactly_128_chars_valid(self):
        assert check_gpo_name("a" * 128) is None

    def test_129_chars_invalid(self):
        assert check_gpo_name("a" * 129) is not None

    def test_empty_invalid(self):
        assert check_gpo_name("") is not None

    def test_quotes_rejected(self):
        assert check_gpo_name("Policy'test") is not None

    def test_backtick_rejected(self):
        assert check_gpo_name("Policy`test") is not None

    def test_semicolon_rejected(self):
        assert check_gpo_name("Policy;drop") is not None

    def test_unicode_rejected(self):
        assert check_gpo_name("Policy\u00e9") is not None

    def test_space_valid(self):
        assert check_gpo_name("My Test Policy") is None


# ─── DFS namespace (max 80 chars, alphanumeric + _ . -) ─────────────────────


class TestDfsNamespaceBoundary:
    def test_exactly_80_chars_valid(self):
        assert check_dfs_namespace("a" * 80) is None

    def test_81_chars_invalid(self):
        assert check_dfs_namespace("a" * 81) is not None

    def test_empty_invalid(self):
        assert check_dfs_namespace("") is not None

    def test_spaces_rejected(self):
        assert check_dfs_namespace("my namespace") is not None

    def test_quotes_rejected(self):
        assert check_dfs_namespace("ns'test") is not None

    def test_hyphen_underscore_dot_valid(self):
        assert check_dfs_namespace("lab-dfs_v2.0") is None


# ─── domain FQDN (max 255 chars, alphanumeric labels + dots) ────────────────


class TestDomainFqdnBoundary:
    def test_max_length_valid(self):
        fqdn = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 63])
        assert len(fqdn) == 255
        assert check_domain_fqdn(fqdn) is None

    def test_over_255_invalid(self):
        fqdn = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 63, "e"])
        assert len(fqdn) > 255
        assert check_domain_fqdn(fqdn) is not None

    def test_empty_invalid(self):
        assert check_domain_fqdn("") is not None

    def test_single_label_no_dot_invalid(self):
        assert check_domain_fqdn("TESTLAB") is not None

    def test_leading_dot_invalid(self):
        assert check_domain_fqdn(".TESTLAB.LOCAL") is not None

    def test_trailing_dot_invalid(self):
        assert check_domain_fqdn("TESTLAB.LOCAL.") is not None

    def test_hyphen_in_label_valid(self):
        assert check_domain_fqdn("my-lab.local") is None

    def test_leading_hyphen_in_label_invalid(self):
        assert check_domain_fqdn("-lab.local") is not None


# ─── OU distinguished name ──────────────────────────────────────────────────


class TestOuDnEdge:
    def test_spaces_in_ou_value(self):
        assert check_ou_dn("OU=Test Users,DC=LAB,DC=LOCAL") is None

    def test_deeply_nested_ou(self):
        assert check_ou_dn("OU=L3,OU=L2,OU=L1,DC=LAB,DC=LOCAL") is None

    def test_cn_prefix_valid(self):
        assert check_ou_dn("CN=Users,DC=LAB,DC=LOCAL") is None

    def test_dc_prefix_valid(self):
        assert check_ou_dn("DC=LAB,DC=LOCAL") is None

    def test_lowercase_prefix_valid(self):
        assert check_ou_dn("ou=Test,dc=lab,dc=local") is None

    def test_empty_invalid(self):
        assert check_ou_dn("") is not None

    def test_no_prefix_invalid(self):
        assert check_ou_dn("Users,DC=LAB,DC=LOCAL") is not None


# ─── UNC path ───────────────────────────────────────────────────────────────


class TestUncPathEdge:
    def test_valid_basic(self):
        assert check_unc_path(r"\\SERVER\Share") is None

    def test_valid_with_subfolder(self):
        assert check_unc_path(r"\\SERVER\Share\Sub") is None

    def test_missing_share_invalid(self):
        assert check_unc_path(r"\\SERVER") is not None

    def test_single_backslash_invalid(self):
        assert check_unc_path(r"\SERVER\Share") is not None

    def test_forward_slash_invalid(self):
        assert check_unc_path("//SERVER/Share") is not None

    def test_empty_invalid(self):
        assert check_unc_path("") is not None
