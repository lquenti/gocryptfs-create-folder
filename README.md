# gocryptfs Create Folder

Creates a [gocryptfs](https://github.com/rfjakob/gocryptfs) folder based on a plain folder without relying on gocryptfs/FUSE.

## Install

```
pip install pycryptodome
```

## Usage

```
python3 gocryptfs_create_folder.py OUTPUTDIR INPUTDIR
```

`OUTPUTDIR` must already exist and be empty.

## Use as a library

I recommend to just copy `gocryptfs_create_folder.py` file in your own codebase.

```python
from gocryptfs_create_folder import create_gocryptfs_folder

create_gocryptfs_folder("out/", "in/", "my password")
```

Note that it does no path validation on its own.

## Acknowledgement

Of course, intended to be used with the insanely good [gocryptfs](https://github.com/rfjakob/gocryptfs).

This repo is based on the **great** work of `gocryptfs-inspect`, see
- <https://github.com/maxpat78/gocryptfs-inspect>
- <https://github.com/slackner/gocryptfs-inspect>

For other features such as file- or filename decryption, see those repos

The EME code is a port of
- <https://github.com/rfjakob/eme>
with a look at
- <https://github.com/alexey-lapin/eme-java>
