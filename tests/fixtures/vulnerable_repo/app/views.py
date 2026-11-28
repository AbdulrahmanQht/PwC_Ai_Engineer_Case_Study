import os
import subprocess

from app.db import find_user


def ping_host(request):
    host = request.args["host"]
    cmd = "ping -c 1 " + host
    return subprocess.run(cmd, shell=True, capture_output=True).stdout


def run_formula(request):
    expression = request.args["expr"]
    return eval(expression)


def read_report(request):
    name = request.args["name"]
    with open(os.path.join("reports", name)) as handle:
        return handle.read()


def profile(request):
    return find_user(request.args["username"])