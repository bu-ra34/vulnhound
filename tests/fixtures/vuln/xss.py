from django.utils.safestring import mark_safe
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, Markup, request

app = Flask(__name__)
api = FastAPI()


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return Markup("<h1>Hello " + name + "</h1>")  # VH-EXPECT: xss


def profile(request):
    bio = request.GET.get("bio", "")
    return mark_safe("<p>" + bio + "</p>")  # VH-EXPECT: xss


@api.get("/page")
def page(q: str):
    return HTMLResponse("<div>" + q + "</div>")  # VH-EXPECT: xss
