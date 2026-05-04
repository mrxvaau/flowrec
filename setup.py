from setuptools import setup, find_packages

setup(
    name="flowrec",
    version="1.0.0",
    description="Local HTTPS API Flow Recorder & Analyzer",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "mitmproxy>=10.0.0",
    ],
    extras_require={
        "brotli": ["brotli>=1.0.9"],
    },
    entry_points={
        "console_scripts": [
            "flowrec=flowrec.cli.commands:main",
        ],
    },
)
