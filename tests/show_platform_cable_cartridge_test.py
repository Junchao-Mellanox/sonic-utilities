import json
import os
import sys

from click.testing import CliRunner
from unittest.mock import MagicMock, patch

test_path = os.path.dirname(os.path.abspath(__file__))
modules_path = os.path.dirname(test_path)
sys.path.insert(0, modules_path)

import show.platform as show_platform  # noqa: E402


def _make_state_db(table_data):
    state_db = MagicMock()
    state_db.STATE_DB = 'STATE_DB'

    def _keys(db_id, pattern):
        prefix = pattern.rstrip('*')
        return [k for k in table_data if k.startswith(prefix)]

    def _get_all(db_id, key):
        return table_data.get(key)

    state_db.keys.side_effect = _keys
    state_db.get_all.side_effect = _get_all
    return state_db


class TestShowPlatformCableCartridge(object):
    """Tests for 'show platform cable-cartridge [--json]'"""

    def test_all_cartridges_present_table_and_json(self):
        table_data = {
            'CABLE_CARTRIDGE_INFO|cartridge10': {
                'presence': 'true',
                'slot_id': '1',
                'tray_id': '2',
                'serial_number': 'SN010',
                'part_number': 'PN010',
                'manufacture_date': '08/10/24 - 09:00:00',
            },
            'CABLE_CARTRIDGE_INFO|cartridge1': {
                'presence': 'true',
                'slot_id': '0',
                'tray_id': '1',
                'serial_number': '1783224040338',
                'part_number': '755-24972-0003-000',
                'manufacture_date': '08/09/24 - 07:06:00',
            },
            'CABLE_CARTRIDGE_INFO|cartridge2': {
                'presence': 'true',
                'slot_id': '0',
                'tray_id': '1',
                'serial_number': '1783224040357',
                'part_number': '755-24972-0003-000',
                'manufacture_date': '08/09/24 - 08:11:00',
            },
        }
        state_db = _make_state_db(table_data)
        runner = CliRunner()

        with patch.object(show_platform, '_get_state_db', return_value=state_db):
            res_table = runner.invoke(show_platform.platform.commands['cable-cartridge'])
            res_json = runner.invoke(show_platform.platform.commands['cable-cartridge'], ['--json'])

        assert res_table.exit_code == 0
        lines = [line for line in res_table.output.splitlines() if line.strip()]
        assert lines[0].startswith('Name')
        assert 'Presence' in lines[0]
        assert 'Manufacturing Date' in lines[0]
        # Verify natural sort order: cartridge1, cartridge2, cartridge10
        assert lines[2].startswith('cartridge1 ')
        assert 'Present' in lines[2]
        assert '1783224040338' in lines[2]
        assert lines[3].startswith('cartridge2 ')
        assert lines[4].startswith('cartridge10 ')

        assert res_json.exit_code == 0
        parsed = json.loads(res_json.output)
        assert [row['name'] for row in parsed] == ['cartridge1', 'cartridge2', 'cartridge10']
        assert parsed[0] == {
            'name': 'cartridge1',
            'presence': 'true',
            'slot_id': '0',
            'tray_id': '1',
            'serial_number': '1783224040338',
            'part_number': '755-24972-0003-000',
            'manufacture_date': '08/09/24 - 07:06:00',
        }

    def test_absent_cartridge_renders_not_present_and_na(self):
        table_data = {
            'CABLE_CARTRIDGE_INFO|cartridge1': {
                'presence': 'true',
                'slot_id': '0',
                'tray_id': '1',
                'serial_number': '1783224040338',
                'part_number': '755-24972-0003-000',
                'manufacture_date': '08/09/24 - 07:06:00',
            },
            'CABLE_CARTRIDGE_INFO|cartridge2': {
                'presence': 'false',
                'slot_id': 'N/A',
                'tray_id': 'N/A',
                'serial_number': 'N/A',
                'part_number': 'N/A',
                'manufacture_date': 'N/A',
            },
        }
        state_db = _make_state_db(table_data)
        runner = CliRunner()

        with patch.object(show_platform, '_get_state_db', return_value=state_db):
            res_table = runner.invoke(show_platform.platform.commands['cable-cartridge'])
            res_json = runner.invoke(show_platform.platform.commands['cable-cartridge'], ['-j'])

        assert res_table.exit_code == 0
        assert 'Present' in res_table.output
        assert 'Not Present' in res_table.output

        assert res_json.exit_code == 0
        parsed = json.loads(res_json.output)
        assert parsed[1] == {
            'name': 'cartridge2',
            'presence': 'false',
            'slot_id': 'N/A',
            'tray_id': 'N/A',
            'serial_number': 'N/A',
            'part_number': 'N/A',
            'manufacture_date': 'N/A',
        }

    def test_no_cartridges_empty_table_and_empty_json(self):
        state_db = _make_state_db({})
        runner = CliRunner()

        with patch.object(show_platform, '_get_state_db', return_value=state_db):
            res_table = runner.invoke(show_platform.platform.commands['cable-cartridge'])
            res_json = runner.invoke(show_platform.platform.commands['cable-cartridge'], ['--json'])

        assert res_table.exit_code == 0
        lines = [line for line in res_table.output.splitlines() if line.strip()]
        assert len(lines) == 2  # header + underline only
        assert 'Name' in lines[0]
        assert 'Presence' in lines[0]

        assert res_json.exit_code == 0
        assert json.loads(res_json.output) == []

    def test_generate_dump_includes_cable_cartridge(self):
        generate_dump_path = os.path.join(modules_path, 'scripts', 'generate_dump')
        with open(generate_dump_path, 'r') as fp:
            content = fp.read()
        assert 'save_cmd "show platform cable-cartridge" "cable_cartridge"' in content

    def test_db_error_exits_nonzero(self):
        runner = CliRunner()
        with patch.object(show_platform, '_get_state_db', side_effect=RuntimeError('redis down')):
            result = runner.invoke(show_platform.platform.commands['cable-cartridge'])
        assert result.exit_code == 1
        assert 'Error: Failed to retrieve cable cartridge information' in result.output
