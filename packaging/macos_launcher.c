#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int child_path(char *output, const char *prefix, const char *name) {
    int length = snprintf(output, PATH_MAX, "%s/%s", prefix, name);
    return length >= 0 && length < PATH_MAX;
}

int main(int argc, char **argv) {
    char executable[PATH_MAX];
    char contents[PATH_MAX];
    uint32_t size = sizeof(executable);
    if (_NSGetExecutablePath(executable, &size) != 0 || !realpath(executable, contents)) {
        perror("Deluxe Guard could not locate its application bundle");
        return 1;
    }
    char *leaf = strrchr(contents, '/');
    if (!leaf) return 1;
    *leaf = '\0';
    char *parent = strrchr(contents, '/');
    if (!parent) return 1;
    *parent = '\0';

    char python[PATH_MAX];
    char script[PATH_MAX];
    char certificates[PATH_MAX];
    if (!child_path(python, contents, "Resources/python/bin/python3.12") ||
        !child_path(script, contents, "Resources/app/desktop_app.py") ||
        !child_path(certificates, contents, "Resources/python/lib/python3.12/site-packages/certifi/cacert.pem")) {
        fputs("Deluxe Guard's installation path is too long.\n", stderr);
        return 1;
    }
    setenv("SSL_CERT_FILE", certificates, 0);
    char **arguments = calloc((size_t)argc + 3, sizeof(*arguments));
    if (!arguments) return 1;
    arguments[0] = python;
    arguments[1] = "-I";
    arguments[2] = script;
    for (int index = 1; index < argc; index++) arguments[index + 2] = argv[index];
    execv(python, arguments);
    perror("Deluxe Guard could not start its bundled runtime");
    free(arguments);
    return 1;
}
