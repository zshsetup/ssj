#!/bin/sh
# The real ssh, as /usr/local/bin/ssh in the image of run.sh. A call in the process of a call of
# ssj is one that ssj passed on (it replaces itself with the real ssh), and regress.sh counts it
# apart from the calls that ssj made itself.
if [ -n "${SSJ_REGRESS_CALLS:-}" ] && grep -q "^$$ " "$SSJ_REGRESS_CALLS" 2>/dev/null; then
    echo "$$" >> "$SSJ_REGRESS_PASSED"
fi
exec /usr/local/libexec/ssh "$@"
