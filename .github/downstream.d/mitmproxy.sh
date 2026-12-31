#!/bin/bash -ex

case "${1}" in
    install)
        # seal: pinned to the last mitmproxy commit before the 41.0.3 release (2023-08-01; the Sep-2023 pin of the 41.0.4 seal needs packages the Aug-2023 time machine does not have); its
        # HEAD is three years newer and no longer supports this cryptography release.
        git init -q mitmproxy && git -C mitmproxy fetch -q --depth=1 https://github.com/mitmproxy/mitmproxy f5ff62d36eca61fe0f60ca9c3b5a1cd7e7435c5c && git -C mitmproxy checkout -q FETCH_HEAD
        cd mitmproxy
        git rev-parse HEAD
        pip install -e ".[dev]"
        ;;
    run)
        cd mitmproxy
        pytest test
        ;;
    *)
        exit 1
        ;;
esac
