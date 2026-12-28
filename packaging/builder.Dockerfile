# The image packaging/build.sh builds clifr and the .rpm files in: Rocky Linux
# 8, so that clifr needs no newer glibc than 2.28. Compilers for x86_64 and
# aarch64, and the arm64 libraries to link against (/sysroot): arm64 is
# cross-compiled, nothing runs under an emulator.
ARG IMAGE

FROM ${IMAGE} AS sysroot
RUN dnf -q -y install dnf-plugins-core cpio >/dev/null
# dnf download does not check signatures: rpmkeys does. usr/lib and usr/lib64
# are linked by hand, as the filesystem package would.
RUN mkdir -p /tmp/arm64 /sysroot/usr/lib /sysroot/usr/lib64 \
 && ln -s usr/lib /sysroot/lib && ln -s usr/lib64 /sysroot/lib64 \
 && cd /tmp/arm64 \
 && dnf -q download --forcearch aarch64 --arch aarch64 glibc glibc-devel glibc-headers \
	kernel-headers libgcc libstdc++ gcc-toolset-13-gcc gcc-toolset-13-libstdc++-devel \
 && rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial \
 && for r in *.rpm; do \
	rpmkeys --checksig "$r" | grep -q 'digests signatures OK$' || { rpmkeys --checksig -v "$r"; exit 1; }; \
	rpm2cpio "$r" | (cd /sysroot && cpio -idm --quiet) || exit 1; \
    done \
 && rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' *.rpm >/sysroot/packages

FROM ${IMAGE}
RUN dnf -q -y install epel-release >/dev/null \
 && dnf -q -y install gcc-toolset-13-gcc-c++ gcc-c++-aarch64-linux-gnu rpm-build systemd >/dev/null \
 && dnf clean all >/dev/null
COPY --from=sysroot /sysroot /sysroot
