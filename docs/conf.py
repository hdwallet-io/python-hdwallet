# Configuration file for the Sphinx documentation builder.
#
# This file only contains a selection of the most common options. For a full
# list see the documentation:
# https://www.sphinx-doc.org/en/master/usage/configuration.html

# -- Path setup --------------------------------------------------------------

# If extensions (or modules to document with autodoc) are in another directory,
# add these directories to sys.path here. If the directory is relative to the
# documentation root, use os.path.abspath to make it absolute, like shown here.

import os
import sys
import datetime

sys.path.insert(0, os.path.abspath(".."))

from hdwallet.info import (
    __version__, __author__
)

# -- Project information -----------------------------------------------------

project = "HDWallet"
copyright = f"2020-{datetime.datetime.now().year}, {__author__}"
author = __author__

# The full version, including alpha/beta/rc tags
release = __version__
# The short version (EPUB3 requires it)
version = __version__

# The root toctree document.
root_doc = "toctree"

# -- General configuration ---------------------------------------------------

# Add any Sphinx extension module names here, as strings. They can be
# extensions coming with Sphinx (named "sphinx.ext.*") or your custom
# ones.
extensions = [
    "sphinx.ext.autodoc",
    "sphinx_click.ext",
    "docs.sphinx_ext"
]

# Add any paths that contain templates here, relative to this directory.
templates_path = ["templates"]

# List of patterns, relative to source directory, that match files and
# directories to ignore when looking for source files.
# This pattern also affects html_static_path and html_extra_path.
exclude_patterns = []

# -- Options for HTML output -------------------------------------------------

# The theme to use for HTML and HTML Help pages.  See the documentation for
# a list of builtin themes.
html_theme = "furo"
# Product logo name
html_logo = "static/svg/hdwallet-logo.svg"
# Theme options
html_theme_options = {
    # "canonical_url": "",
    # "analytics_id": "UA-XXXXXXX-1",  #  Provided by Google in your dashboard
    # "logo_only": False,
    # "display_version": True,
    # "prev_next_buttons_location": "bottom",
    # "style_external_links": False,
    # "vcs_pageview_mode": "",
    # "style_nav_header_background": "white",
    # Toc options
    # "collapse_navigation": True,
    # "sticky_navigation": True,
    # "navigation_depth": 4,
    # "includehidden": True,
    # "titles_only": False

    # "light_css_variables": {
        # "color-brand-primary": "darkblue",
        # "color-brand-content": "darkblue",
        # "color-admonition-background": "black",
    # },
    # "dark_css_variables": {
    #     "color-brand-primary": "green",
    #     "color-brand-content": "green",
        # "color-admonition-background": "white",
    # },
    # "sidebar_hide_name": True,
    # "navigation_with_keys": True,
    # "announcement": "<em>Important</em> announcement!",
}

# Set a minimal HTML title
html_title = release

# Add any paths that contain custom static files (such as style sheets) here,
# relative to this directory. They are copied after the builtin static files,
# so a file named "default.css" will overwrite the builtin "default.css".
html_static_path = ["static", "static/css", "static/svg"]

# Autodoc member order
autodoc_member_order = "bysource"


# Sphinx docs setup.
def setup(sphinx):
    sphinx.add_css_file("css/hdwallet.css")
