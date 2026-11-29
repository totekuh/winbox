"""CLI unit tests for AD list error/empty paths and missing happy paths."""

from __future__ import annotations

from winbox.cli import cli
from winbox.vm.guest import ExecResult


# ─── ad user list ────────────────────────────────────────────────────────────


class TestAdUserListEmpty:
    def test_list_empty(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "user", "list"])
        assert result.exit_code == 0
        assert "No domain users found" in result.output


class TestAdUserListFailure:
    def test_list_ps_failure(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            1, "", "ADWS not responding",
        )
        result = runner.invoke(cli, ["ad", "user", "list"])
        assert result.exit_code != 0


# ─── ad group list ───────────────────────────────────────────────────────────


class TestAdGroupList:
    def test_list_groups(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            0, "IT-Admins  Global  IT administrators", "",
        )
        result = runner.invoke(cli, ["ad", "group", "list"])
        assert result.exit_code == 0
        assert "IT-Admins" in result.output

    def test_list_empty(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "group", "list"])
        assert result.exit_code == 0
        assert "No groups found" in result.output

    def test_list_ps_failure(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            1, "", "ADWS error",
        )
        result = runner.invoke(cli, ["ad", "group", "list"])
        assert result.exit_code != 0


# ─── ad group delete (happy path) ───────────────────────────────────────────


class TestAdGroupDeleteSuccess:
    def test_delete_success(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "group", "delete", "OldGroup"])
        assert result.exit_code == 0
        script = mock_env.exec_powershell.call_args[0][0]
        assert "Remove-ADGroup" in script
        assert "-Server localhost" in script


# ─── ad ou list ──────────────────────────────────────────────────────────────


class TestAdOuList:
    def test_list_ous(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            0, "TestOU  OU=TestOU,DC=TEST,DC=LOCAL", "",
        )
        result = runner.invoke(cli, ["ad", "ou", "list"])
        assert result.exit_code == 0
        assert "TestOU" in result.output

    def test_list_empty(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "ou", "list"])
        assert result.exit_code == 0
        assert "No organizational units found" in result.output

    def test_list_ps_failure(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            1, "", "ADWS error",
        )
        result = runner.invoke(cli, ["ad", "ou", "list"])
        assert result.exit_code != 0


# ─── ad gpo list ─────────────────────────────────────────────────────────────


class TestAdGpoList:
    def test_list_gpos(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            0,
            "TestPolicy  {abc-123}  AllSettingsEnabled",
            "",
        )
        result = runner.invoke(cli, ["ad", "gpo", "list"])
        assert result.exit_code == 0
        assert "TestPolicy" in result.output

    def test_list_empty(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "gpo", "list"])
        assert result.exit_code == 0
        assert "No GPOs found" in result.output

    def test_list_ps_failure(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            1, "", "GPO query failed",
        )
        result = runner.invoke(cli, ["ad", "gpo", "list"])
        assert result.exit_code != 0


# ─── ad computer list ────────────────────────────────────────────────────────


class TestAdComputerListEmpty:
    def test_list_empty(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(0, "", "")
        result = runner.invoke(cli, ["ad", "computer", "list"])
        assert result.exit_code == 0
        assert "No computer accounts found" in result.output


class TestAdComputerListFailure:
    def test_list_ps_failure(self, runner, mock_env):
        mock_env.exec_powershell.return_value = ExecResult(
            1, "", "AD error",
        )
        result = runner.invoke(cli, ["ad", "computer", "list"])
        assert result.exit_code != 0


# ─── CLI boundary validation ────────────────────────────────────────────────


class TestAdCliBoundary:
    def test_user_create_21_char_sam(self, runner, mock_env):
        result = runner.invoke(
            cli, ["ad", "user", "create", "a" * 21, "--password", "P@ss1"],
        )
        assert result.exit_code != 0

    def test_gpo_create_129_char_name(self, runner, mock_env):
        result = runner.invoke(cli, ["ad", "gpo", "create", "x" * 129])
        assert result.exit_code != 0

    def test_dfs_create_81_char_namespace(self, runner, mock_env):
        result = runner.invoke(
            cli,
            ["ad", "dfs", "create", "n" * 81, "--target", r"\\S\X"],
        )
        assert result.exit_code != 0
