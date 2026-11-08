"""G-only storage layout for unchanged genuine V3 native admission inputs.

Capture and first-receipt bytes already fsynced by the owned root transport
are retained once. V3 logical names resolve through a sealed location map;
profile, entry chain and manifest bytes keep the original V3 schema. There
are no links, source operations, capabilities or filesystem repairs here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

from native_clock_channel_v4 import canonical, require, sha

SERIES_KIND='durable_root_native_delegated_positive_series_v3a'
MAX_CAPTURE_BYTES=24*1024*1024
MAX_SERIES_BYTES=128*1024*1024
ASSETS=('DMZ','INTERNAL')


def _sync_directory(path):
    if os.name=='posix':
        descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)


def _write_new(path,raw):
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0)
    descriptor=os.open(path,flags,0o600)
    with os.fdopen(descriptor,'wb')as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    _sync_directory(path.parent)


def checked_directory(path):
    path=Path(path).absolute()
    for current in (*reversed(path.parents),path):
        meta=current.lstat()
        require(stat.S_ISDIR(meta.st_mode)and not stat.S_ISLNK(meta.st_mode)and
            not(getattr(meta,'st_file_attributes',0)&0x400),'G_root_or_parent_reparse_or_not_directory')
    require(os.path.normcase(str(path.resolve(strict=True)))==os.path.normcase(str(path)),
        'G_canonical_original_root_required')
    return path


def checked_read(root,path,maximum):
    """Bounded, unchanged, regular inside-root original; no reparse aliases."""
    root=checked_directory(root);path=Path(path).absolute()
    require(path.is_relative_to(root),'G_original_input_path_escape')
    current=root
    for part in path.relative_to(root).parts:
        current=current/part;meta=current.lstat()
        require(not stat.S_ISLNK(meta.st_mode) and not(getattr(meta,'st_file_attributes',0)&0x400),
            'G_original_input_reparse_or_symlink')
        if current!=path:require(stat.S_ISDIR(meta.st_mode),'G_original_parent_not_directory')
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode)and before.st_nlink==1 and 0<before.st_size<=maximum,
        'G_bounded_single_regular_original_required')
    with path.open('rb') as stream:
        opened=os.fstat(stream.fileno());raw=stream.read(maximum+1);finished=os.fstat(stream.fileno())
    after=path.lstat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_mode)
    require(len(raw)<=maximum and identity(before)==identity(opened)==identity(finished)==identity(after)and
        path.resolve(strict=True)==path,
        'G_original_changed_during_bounded_read')
    return raw


class SingleCopyNativeSeriesV4g:
    """Collector metadata writer; original factories alone grant admission."""
    def __init__(self,directory,profile):
        self.directory=Path(directory).absolute();self.root=checked_directory(self.directory.parent)
        require(self.root.is_dir()and not self.directory.exists(),'new_G_series_directory_required')
        self.directory.mkdir(mode=0o700)
        self.layout=self.root/'series-locations';self.layout.mkdir(mode=0o700)
        _sync_directory(self.root)
        self.profile=json.loads(canonical(profile));self.entries=[];self.bytes=0;self.closed=False;self.fault=False
        self.locations={'profile.json':'series/profile.json'};self._used=set()
        _write_new(self.directory/'profile.json',canonical(profile)+b'\n')

    def append(self,asset,capture_raw,receipt_raw,*,capture_path,receipt_path):
        require(not self.closed and not self.fault and asset in ASSETS and len(self.entries)<4096,
            'bounded_open_G_native_epoch_required')
        require(type(capture_raw)is bytes and type(receipt_raw)is bytes and 0<len(capture_raw)<=MAX_CAPTURE_BYTES and
            0<len(receipt_raw)<=65536 and self.bytes+len(capture_raw)+len(receipt_raw)<=MAX_SERIES_BYTES,
            'unchanged_native_acquisition_series_capacity')
        sequence=len(self.entries)+1
        paths=[Path(capture_path).absolute(),Path(receipt_path).absolute()]
        require(len(set(paths))==2 and not(set(paths)&self._used),'G_original_capture_or_receipt_reused')
        # The first durable originals must exist with EXACT bytes before any
        # entry or map is written. Never create a second capture/receipt file.
        require(checked_read(self.root,paths[0],MAX_CAPTURE_BYTES)==capture_raw and
            checked_read(self.root,paths[1],65536)==receipt_raw,'G_retained_first_original_bytes_required')
        query=sum(e['asset_id']==asset for e in self.entries)
        expected=self.root/f'poll-{query:03d}-{asset}'
        require(paths==[expected/'capture.json',expected/'receipt.json'],'G_exact_original_poll_locations_required')
        entry={'sequence':sequence,'asset_id':asset,'previous_sha256':sha(canonical(self.entries[-1]))if self.entries else None,
            'capture':f'capture-{sequence:05d}.json','receipt':f'receipt-{sequence:05d}.json',
            'capture_sha256':sha(capture_raw),'receipt_sha256':sha(receipt_raw)}
        mapped={entry['capture']:paths[0].relative_to(self.root).as_posix(),
            entry['receipt']:paths[1].relative_to(self.root).as_posix(),
            f'entry-{sequence:05d}.json':f'series/entry-{sequence:05d}.json'}
        try:
            _write_new(self.layout/f'entry-{sequence:05d}.json',canonical({'sequence':sequence,'locations':mapped})+b'\n')
            _write_new(self.directory/f'entry-{sequence:05d}.json',canonical(entry)+b'\n')
            self.entries.append(entry);self.locations.update(mapped);self._used.update(paths)
            self.bytes+=len(capture_raw)+len(receipt_raw)
        except BaseException:self.fault=True;raise
        return dict(entry)

    def manifest(self):
        return {'schema_version':3,'kind':SERIES_KIND,'profile_sha256':sha(canonical(self.profile)),'entries':self.entries}

    def finalize(self):
        require(not self.closed and not self.fault and self.entries,'complete_nonempty_G_collector_epoch_required')
        self.closed=True
        _write_new(self.directory/'acquisition-series.json',canonical(self.manifest())+b'\n')
        self.locations['acquisition-series.json']='series/acquisition-series.json'
        return self.manifest()

    def logical_files(self):
        files={name:checked_read(self.root,self.root/relative,MAX_CAPTURE_BYTES)
            for name,relative in self.locations.items()}
        files['acquisition-series.json']=canonical(self.manifest())+b'\n'
        return files


def verify_open_prefix(series,clocks,enrollment,evidence):
    files=series.logical_files();pairs={asset:clock.capsules for asset,clock in clocks.items()}
    inputs={name:sha(raw)for name,raw in files.items()}
    for asset,values in pairs.items():
        for i,pair in enumerate(values):
            for name,raw in zip((f'clock-{asset}-{i:03d}.json',f'clock-receipt-{asset}-{i:03d}.json'),pair):
                inputs[name]=sha(raw)
    return evidence.verify_native_series_v3(files,pairs,enrollment,expected_input_inventory_sha256=sha(canonical(inputs)))


def admission_files(series,clocks,directory):
    require(series.closed and not series.fault,'closed_G_series_for_sealed_input_map_required')
    locations=dict(series.locations);directory=Path(directory).resolve(strict=True)
    for asset,clock in clocks.items():
        for i in range(len(clock.capsules)):
            for logical,physical in ((f'clock-{asset}-{i:03d}.json',f'clock-{i:03d}.json'),
                    (f'clock-receipt-{asset}-{i:03d}.json',f'clock-receipt-{i:03d}.json')):
                locations[logical]=(clock.directory/physical).relative_to(directory).as_posix()
    return locations,{name:sha(checked_read(directory,directory/path,MAX_CAPTURE_BYTES))for name,path in locations.items()}


def validate_locations(directory,locations,files,queries_per_asset=22):
    """Require the original once-retained poll paths, including entry maps."""
    directory=Path(directory).resolve(strict=True);manifest=json.loads(files['acquisition-series.json'])
    expected={'profile.json':'series/profile.json','acquisition-series.json':'series/acquisition-series.json'}
    count={a:0 for a in ASSETS}
    for entry in manifest['entries']:
        asset=entry['asset_id'];require(asset in count,'G_exact_asset_required')
        query=count[asset];count[asset]+=1;seq=entry['sequence']
        mapped={entry['capture']:f'poll-{query:03d}-{asset}/capture.json',
            entry['receipt']:f'poll-{query:03d}-{asset}/receipt.json',f'entry-{seq:05d}.json':f'series/entry-{seq:05d}.json'}
        raw=checked_read(directory,directory/'series-locations'/f'entry-{seq:05d}.json',65536)
        require(json.loads(raw)=={'sequence':seq,'locations':mapped},'G_sealed_original_location_entry_changed')
        expected.update(mapped)
        require(not(directory/'series'/entry['capture']).exists()and not(directory/'series'/entry['receipt']).exists(),
            'G_second_physical_capture_or_receipt_copy_forbidden')
    require(count=={a:queries_per_asset for a in ASSETS},'G_all_original_queries_required')
    for asset in ASSETS:
        for i in range(queries_per_asset+1):
            expected[f'clock-{asset}-{i:03d}.json']=f'clock-{asset}/clock-{i:03d}.json'
            expected[f'clock-receipt-{asset}-{i:03d}.json']=f'clock-{asset}/clock-receipt-{i:03d}.json'
    require(locations==expected,'G_exact_sealed_single_copy_input_locations_required')
