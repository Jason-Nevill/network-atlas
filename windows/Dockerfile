# Builds the setup program for Windows on Linux: Python for Windows, the packages and Network Atlas in one file. Use build.sh.
FROM python:3.14-slim-trixie AS build
# From https://www.python.org/downloads/. The first two numbers must be those of the image above. Take the SHA-256 from the page of the release.
ARG PYTHON=3.14.11
ARG PYTHON_SHA256=52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964
RUN apt-get update && apt-get install -y --no-install-recommends nsis librsvg2-bin icoutils && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir packaging==26.0
WORKDIR /src
RUN python - <<EOT
import hashlib, io, urllib.request, zipfile
data = urllib.request.urlopen("https://www.python.org/ftp/python/$PYTHON/python-$PYTHON-embed-amd64.zip").read()
assert hashlib.sha256(data).hexdigest() == "$PYTHON_SHA256", "Python for Windows is not the expected file"
zipfile.ZipFile(io.BytesIO(data)).extractall("/payload/python")
EOT
COPY requirements.lock ./
COPY windows/requirements.txt windows/check.py windows/
RUN pip install --no-cache-dir --no-deps --only-binary=:all: --platform win_amd64 --implementation cp --python-version 3.14 --target /payload/python/Lib/site-packages -r windows/requirements.txt \
    && rm -rf /payload/python/Lib/site-packages/bin && python windows/check.py /payload/python/Lib/site-packages \
    && printf 'python314.zip\r\n.\r\nLib\\site-packages\r\n..\r\n' > /payload/python/python314._pth
COPY --from=license LICENSE /payload/
COPY install.ps1 /payload/
COPY atlas/ /payload/atlas/
COPY windows/ windows/
RUN python -m compileall -q --invalidation-mode unchecked-hash -s /payload /payload/python/Lib /payload/atlas \
    && for size in 16 32 48 256; do rsvg-convert -w $size -h $size /payload/atlas/web/icon.svg -o /tmp/$size.png; done && icotool -c -o /payload/network-atlas.ico /tmp/16.png /tmp/32.png /tmp/48.png --raw=/tmp/256.png \
    && version=$(python -c "import re; print(re.search(r'\"(.+)\"', open('/payload/atlas/__init__.py').read().split('__version__')[1])[1])") \
    && mkdir /out && makensis -V2 -WX -DVERSION=$version windows/setup.nsi && cd /out && sha256sum *.exe > SHA256SUMS

FROM scratch
COPY --from=build /out/ /
