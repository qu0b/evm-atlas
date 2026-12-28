# A checked path can lead elsewhere later

`dataset promote` lists the staged files once and refuses links. It read each file up to hours later, after the
compilations before it, and then looked only at the last part of the path. A contributor who replaced a directory
above the file by a link in the meantime could make the promoter read a file with the same name outside of `staging/`.
A valid bundle or segment there would have been published, and the reason for rejecting any other file may quote it.

- **What failed:** the tests staged links before the run. They were all refused, because the listing does not follow
  links. No test changed anything between the listing and the reading.
- **What works:** compare the resolved path with the listed one every time a file is opened. The directory `staging/`
  itself may be a link, because the promoter chose it.
- **What is left:** a swap in the microseconds between the check and the opening. Closing that needs `openat2` or a
  descriptor per directory, which the standard library does not offer.
- **Apply it elsewhere:** a check of a path holds only at the moment of the check. If the use comes later, check again
  there, and test it by changing the directory in between.
