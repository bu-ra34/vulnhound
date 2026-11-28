from html import escape

from django.utils.safestring import mark_safe
from flask import Flask, Markup, request

app = Flask(__name__)


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    # escaped before being marked safe -> taint cleared, not XSS
    return Markup("<h1>Hello " + escape(name) + "</h1>")


def profile(request):
    bio = request.GET.get("bio", "")
    return mark_safe(escape(bio))


@app.route("/static-banner")
def banner():
    # constant HTML, nothing tainted
    return Markup("<h1>Welcome</h1>")
