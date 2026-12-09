"""Foreground deployment completion and error propagation regressions."""
import base64
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from airlock.mcp.server import airlock_deploy_app, airlock_update_vm

ROOT = Path(__file__).resolve().parents[1]


class DeploymentCompletionTests(unittest.TestCase):
    def generator(self):
        spec = importlib.util.spec_from_file_location('sync_foreground_test', ROOT / '.agents/skills/airlock_rsync/scripts/generate_sync.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_foreground_waits_and_returns_hook_exit_status_without_port_killing(self):
        generator = self.generator()
        script = generator.generate_shell_script('demo-vm', [{'name':'app','local_path':'../app','remote_path':'~/app/','post_deploy':'true','post_deploy_mode':'foreground'}], [])
        remote = script.split("<<'POST_DEPLOY_EOF'\n",1)[1].split('\nPOST_DEPLOY_EOF',1)[0]
        self.assertIn('|foreground"', script)
        self.assertEqual(subprocess.run(['bash','-n'], input=script, text=True, capture_output=True).returncode, 0)
        for expected in (0, 17):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                marker = root / "port-probed"
                probe = root / "ss"
                probe.write_text('#!/bin/sh\n: > "$AIRLOCK_TEST_MARKER"\n')
                probe.chmod(0o755)
                env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], AIRLOCK_TEST_MARKER=str(marker))
                hook = "sleep 0.1; printf 'finished\\n' > completed; exit " + str(expected)
                encoded = base64.b64encode(hook.encode()).decode()
                completed = subprocess.run(['bash','-s','--',directory,'invalid-port-must-not-be-used',encoded,'foreground'], input=remote, text=True, capture_output=True, timeout=5, env=env)
                self.assertEqual(completed.returncode, expected, completed.stderr)
                self.assertTrue((root/'completed').exists())
                self.assertTrue((root/'app.log').exists())
                self.assertNotIn('kill:', completed.stderr)
                self.assertFalse(marker.exists(), "foreground deployment probed port owners")

    def test_default_background_mode_and_invalid_mode(self):
        generator = self.generator()
        script = generator.generate_shell_script('demo-vm', [{'name':'app','local_path':'../app','remote_path':'~/app/','post_deploy':'true'}], [])
        self.assertIn('|background"', script)
        self.assertIn('nohup bash -lc "$cmd_str"', script)
        with self.assertRaises(ValueError):
            generator.generate_shell_script('demo-vm', [{'post_deploy_mode':'invalid'}], [])
        self.assertFalse(airlock_update_vm('demo-vm', post_deploy_mode='invalid')['success'])

    def test_build_failure_and_failed_health_do_not_report_success(self):
        failed = {'success':False,'returncode':17,'stdout':'build failed','stderr':''}
        with patch('airlock.mcp.server._run_command', return_value=failed.copy()) as run, patch('airlock.mcp.server.airlock_health_check') as health:
            result = airlock_deploy_app('demo-vm', verify_health=True)
            self.assertFalse(result['success'])
            self.assertEqual(result['returncode'],17)
            health.assert_not_called()
            self.assertEqual(run.call_args.kwargs['timeout'],1800)
        with patch('airlock.mcp.server._run_command', return_value={'success':True,'returncode':0}), patch('airlock.mcp.server.airlock_health_check', return_value={'healthy':False}):
            result = airlock_deploy_app('demo-vm', verify_health=True)
            self.assertFalse(result['success'])
            self.assertEqual(result['returncode'],1)
        with patch('airlock.mcp.server._run_command', return_value={'success':True,'returncode':0}), patch('airlock.mcp.server.airlock_health_check', return_value={'healthy':True}):
            self.assertTrue(airlock_deploy_app('demo-vm', verify_health=True)['success'])


if __name__ == '__main__': unittest.main()
