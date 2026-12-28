import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase
from infrastructure.accounts.models import User
from infrastructure.backups import envelope,ip_candidate_index as idx,ip_suggestions as suggestions,repositories as storage


class IPSuggestionsTests(TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        base=Path(temp.name);self.root=base/'backups'
        override=self.settings(BACKUP_DIR=self.root,FERNET_KEY_FILE=base/'secret.key')
        override.enable();self.addCleanup(override.disable)
        suggestions._cached.cache_clear()
        self.addCleanup(suggestions._cached.cache_clear)
        self.operator=User.objects.create(username='suggest-op',role='operator')
        self.admin=User.objects.create(username='suggest-admin',role='admin')
        self.viewer=User.objects.create(username='suggest-viewer',role='viewer')

    def write(self,name,text,index=True):
        folder=self.root/'Router';folder.mkdir(parents=True,exist_ok=True)
        path=folder/(name+'.txt');path.write_bytes(envelope.seal(text.encode()))
        if index:self.assertTrue(idx.build(path,storage.read_text))
        return path

    def get(self,q):
        return self.client.post('/api/config-ip-suggestions',{'q':q},content_type='application/json',secure=True)

    def build(self,reset=False,limit=100):
        return suggestions.build_batch(storage,limit=limit,seconds=15,reset=reset)

    def test_all_versions_resumable_role_safe_numeric_and_no_scan(self):
        self.write('20261226_000000','interface Vlan1\n ip address 10.20.30.1 255.255.255.0\n ip address 10.20.30.2 255.255.255.0\n')
        self.write('20261227_000000','interface Vlan2\n ip address 10.20.30.1 255.255.255.0\n ip address 192.0.10.20 255.255.255.0\n snmp-server community 198.18.99.5 RO\n neighbor 2001:db8::1 remote-as 64512\n')
        self.assertFalse(self.build(limit=1)['complete'])
        self.client.force_login(self.operator);self.assertEqual(self.get('10').json()['coverage'],'partial')
        self.assertTrue(self.build()['complete'])
        self.client.force_login(self.viewer);self.assertEqual(self.get('10').status_code,403)
        self.client.force_login(self.operator)
        with patch.object(storage,'device_folders',side_effect=AssertionError('No directory walk')),patch.object(storage,'read_text',side_effect=AssertionError('No raw reads')):
            self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
            self.assertEqual(self.get('10.20').json()['ips'],['10.20.30.1','10.20.30.2','192.0.10.20'])
            self.assertEqual(self.get('.10.20').json()['ips'],['192.0.10.20'])
            self.assertEqual(self.get('2001:db8::/32').json()['ips'],['2001:db8::1'])
            self.assertEqual(self.get('2001:db8:').json()['ips'],['2001:db8::1'])
            self.assertEqual(self.get('198.18').json()['ips'],[])
            self.client.force_login(self.admin);self.assertEqual(self.get('198.18').json()['ips'],[])
        raw=suggestions._location(storage).read_bytes()
        self.assertNotIn(b'198.18.99.5',raw);self.assertNotIn(b'10.20.30.1',raw)
        self.assertEqual(suggestions._location(storage).stat().st_mode&0o777,0o600)

    def test_worker_bootstraps_all_devices_and_history_without_manual_preparation(self):
        old=self.write('20261226_000000','neighbor 10.20.30.11 remote-as 64512',index=False)
        self.write('20261227_000000','neighbor 10.20.30.12 remote-as 64512\nsnmp-server community 10.20.30.13 RO',index=False)
        other=self.root/'Core'
        other.mkdir()
        (other/'older.txt').write_bytes(envelope.seal(b'interface Vlan30\n ip address 10.20.30.14 255.255.255.0'))
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['coverage'],'unavailable')
        self.assertEqual(suggestions.refresh(storage)['state'],'ready')
        self.assertTrue(idx.ready(old))
        expected=['10.20.30.11','10.20.30.12','10.20.30.14']
        with patch.object(storage,'device_folders',side_effect=AssertionError('No folder walk after bootstrap')), \
                patch.object(storage,'read_text',side_effect=AssertionError('No raw reads while typing')):
            suggestions.refresh(storage)
            for prefix in ('10','10.2','10.20.3','10.20.30.1','10.20.30.0/24'):
                self.assertEqual(self.get(prefix).json()['ips'],expected)
        suggestions._location(storage).write_bytes(b'corrupt')
        suggestions.refresh(storage)
        self.assertEqual(self.get('10').json()['ips'],expected)

    def test_worker_resumes_build_and_repairs_legacy_gaps(self):
        self.write('20261226_000000','neighbor 10.2.3.1 remote-as 64512',index=False)
        self.write('20261227_000000','neighbor 10.2.3.2 remote-as 64512',index=False)
        self.assertEqual(self.build()['deferred'],2)
        self.client.force_login(self.operator)
        with patch.object(suggestions,'AUTO_SECONDS',0):
            self.assertEqual(suggestions.refresh(storage)['state'],'building')
            self.assertTrue(self.get('10').json()['building'])
            self.assertEqual(suggestions.refresh(storage)['state'],'ready')
        self.assertEqual(self.get('10').json()['ips'],['10.2.3.1','10.2.3.2'])

    def test_unindexed_partial_bounded_and_stale_source(self):
        path=self.write('20261226_000000','\n'.join(f'neighbor 10.0.1.{i} remote-as 64512' for i in range(1,31)))
        self.write('20261227_000000','neighbor 10.0.2.1 remote-as 64512',index=False)
        self.build()
        self.client.force_login(self.operator)
        response=self.get('10').json();self.assertEqual(response['coverage'],'partial');self.assertEqual(len(response['ips']),15)
        path.write_bytes(envelope.seal(b'neighbor 10.255.2.1 remote-as 64512\n'))
        response=self.get('10').json();self.assertEqual(response['coverage'],'stale');self.assertEqual(response['ips'],[])
        with patch.object(suggestions,'_cached',side_effect=AssertionError('Invalid query must not load catalogue')):
            self.assertEqual(self.get('foo').status_code,400);self.assertEqual(self.get('999.10').status_code,400)

    def test_generation_key_and_corruption_fail_closed(self):
        path=self.write('20261227_000000','neighbor 10.0.2.1 remote-as 64512')
        self.build();self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['ips'],['10.0.2.1'])
        suggestions.mark_changed(storage.root())
        self.assertEqual(self.get('10').json()['coverage'],'stale')
        self.build(reset=True)
        self.assertEqual(self.get('10').json()['coverage'],'indexed')
        p=suggestions._location(storage);p.write_bytes(b'bad')
        self.assertEqual(self.get('10').json()['coverage'],'unavailable')
        self.build(reset=True)
        key=Path(storage.settings.FERNET_KEY_FILE);key.unlink()
        self.assertEqual(self.get('10').json()['ips'],[])

    def test_automatic_new_source_and_removal_keeps_other_version(self):
        old=self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.build()
        self.client.force_login(self.operator)
        staged=storage.stage_backup('Router','neighbor 10.20.30.1 remote-as 64512\nneighbor 10.20.30.2 remote-as 64512\nsnmp-server community 198.18.99.5 RO\n')
        storage.publish_staged(staged);storage.finalize_backup(staged)
        self.assertEqual(self.get('10').json()['coverage'],'stale')
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1'])
        with patch.object(storage,'device_folders',side_effect=AssertionError('No full catalogue walk')),patch.object(storage,'read_text',side_effect=AssertionError('No raw read')):
            self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        self.assertEqual(self.get('198.18').json()['ips'],[])
        self.assertEqual(self.get('10').json()['coverage'],'partial')
        # Remove old proof, actual second version still supplies address.
        old.unlink();idx.remove(old);suggestions.enqueue(storage.root(),old)
        suggestions.mark_changed(storage.root())
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        staged.final.unlink();idx.remove(staged.final);suggestions.enqueue(storage.root(),staged.final)
        suggestions.mark_changed(storage.root())
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],[])

    def test_maintenance_queue_encrypted_and_replay_after_failure(self):
        self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.build()
        path=self.write('20261227_000000','neighbor 10.20.30.2 remote-as 64512')
        suggestions.enqueue(storage.root(),path)
        queue=suggestions._queue_path(storage.root())
        self.assertEqual(queue.stat().st_mode&0o777,0o600)
        data=queue.read_bytes()
        self.assertNotIn(b'20261227_000000',data);self.assertNotIn(b'10.20.30.2',data)
        with patch.object(suggestions,'_save',side_effect=OSError('synthetic write failure')):
            with self.assertRaises(OSError):suggestions.maintain(storage)
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1'])
        self.assertEqual(suggestions.maintain(storage),1)
        suggestions.enqueue(storage.root(),path)
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        obj=suggestions._read(suggestions._location(storage),suggestions._identity(storage))
        self.assertEqual(obj['associations'],2)
        self.assertEqual(suggestions.maintain(storage),0)

    def test_bounded_events_lock_rotation_and_folder_delete(self):
        self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.build()
        path=self.write('20261227_000000','neighbor 10.20.30.2 remote-as 64512')
        for _ in range(3):suggestions.enqueue(storage.root(),path)
        with patch.object(suggestions,'AUTO_BATCH',1):
            self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(suggestions.maintain(storage),2)
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        self.assertEqual(storage.delete_folders([path.parent]),2)
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],[])
        key=Path(storage.settings.FERNET_KEY_FILE);key.unlink()
        self.assertEqual(self.get('10').json()['coverage'],'unavailable')
        self.assertEqual(suggestions.maintain(storage),0)

    def test_catalogue_budget_reports_partial_without_stalling(self):
        self.write('20261227_000000','\n'.join(f'neighbor 10.0.1.{i} remote-as 64512' for i in range(1,31)))
        with patch.object(suggestions,'MAX_PLAIN_BYTES',9000):
            obj=self.build();self.assertTrue(obj['truncated']);self.assertTrue(obj['complete'])
            self.assertLessEqual(obj['estimated_bytes'],9000)
            self.client.force_login(self.operator)
            self.assertEqual(self.get('10').json()['coverage'],'partial')

    def test_new_backup_during_initial_pass_behind_cursor(self):
        self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.write('20261227_000000','neighbor 10.20.30.2 remote-as 64512')
        self.assertFalse(self.build(limit=1)['complete'])
        # New source sorts behind completed cursor. It won't be encountered by
        # resumed full pass, but is recovered by the encrypted journal.
        newest=self.write('20261225_000000','neighbor 10.20.30.3 remote-as 64512')
        suggestions.enqueue(storage.root(),newest)
        suggestions.mark_changed(storage.root())
        self.assertTrue(self.build()['complete'])
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        self.assertEqual(self.get('10').json()['coverage'],'stale')
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2','10.20.30.3'])
        self.assertEqual(self.get('10').json()['coverage'],'partial')

    def test_missing_queue_and_corrupt_queue_recover_future_events(self):
        self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.build()
        self.assertEqual(suggestions.maintain(storage),0)
        queue=suggestions._queue_path(storage.root())
        queue.write_bytes(b'corrupt queue')
        self.assertEqual(suggestions.maintain(storage),0)
        self.assertEqual(queue.with_suffix('.corrupt').read_bytes(),b'corrupt queue')
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['coverage'],'stale')
        path=self.write('20261227_000000','neighbor 10.20.30.2 remote-as 64512')
        suggestions.enqueue(storage.root(),path)
        self.assertEqual(suggestions.maintain(storage),1)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        self.assertEqual(self.get('10').json()['coverage'],'partial')
        self.build(reset=True)
        self.assertEqual(self.get('10').json()['coverage'],'indexed')

    def test_background_defers_sparse_queue_without_catalogue_read(self):
        self.write('20261226_000000','neighbor 10.20.30.1 remote-as 64512')
        self.build()
        path=self.write('20261227_000000','neighbor 10.20.30.2 remote-as 64512')
        suggestions.enqueue(storage.root(),path)
        with patch.object(suggestions,'_read',side_effect=AssertionError('Sparse young queue must not read catalogue')):
            self.assertEqual(suggestions.maintain(storage,force=False),0)
        with patch.object(suggestions.time,'time',return_value=suggestions.time.time()+601):
            self.assertEqual(suggestions.maintain(storage,force=False),1)
        self.client.force_login(self.operator)
        self.assertEqual(self.get('10').json()['ips'],['10.20.30.1','10.20.30.2'])
        suggestions.enqueue(storage.root(),path)
        with patch.object(suggestions,'AUTO_BATCH',1):
            self.assertEqual(suggestions.maintain(storage,force=False),1)
