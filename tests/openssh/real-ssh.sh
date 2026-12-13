#!/bin/sh
# Real ssh of the image, which notes a call that ssj passed on, in the process of its own call.
if [ -n "${SSJ_REGRESS_CALLS:-}" ] && grep -q "^$$ " "$SSJ_REGRESS_CALLS" 2>/dev/null; then
    echo "$$" >> "$SSJ_REGRESS_PASSED"
fi
exec /usr/local/libexec/ssh "$@"
