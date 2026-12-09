# The Packages' image: a Package Repository, ready to read, at `/repository`, and a `cp` to move it.
#
# The NetEye Operator runs it as an init container of the Server's pod:
#
#     cp -R /repository/. <dir>/
#
# into an `emptyDir` that the Server mounts and reads with `[packages.repository] path`. Nothing
# writes a repository at run time: the release laid it out once, with `classisctl package
# repository`, after checking every signature up to the Package Roots. The contract of the image is
# the path `/repository` and what it holds, `packages/<agent_type>@<version>.json` and
# `blobs/<sha256>`, and no symbolic link.
#
# No `RUN`: the image copies a directory that already exists. The build context is that directory,
# named `repository`, and its files are readable by every account, since the init container runs as
# 65532 and copies what it reads. A developer builds it the same way:
#
#     classisctl package repository --out context/repository \
#       --package supervisor@<version>=<archives> --package supervisor@<previous>=<archives>
#     chmod -R a=rX context/repository
#     docker buildx build --platform linux/amd64 --load -t classis-packages:dev \
#       -f packaging/container/packages.Containerfile context
#
# The base is `busybox` for its `cp`, and for nothing else. The tag is named for the reader and the
# digest is what is pulled; a new digest arrives by a reviewed commit.
FROM busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

# The release passes its version and commit; a local build says what it is.
ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="classis-packages" \
      org.opencontainers.image.source="https://github.com/neteye-platform/classis" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

# Owned by root and not writable by the account the init container runs as.
COPY repository /repository

# Numeric, so nothing is looked up.
USER 65532:65532
