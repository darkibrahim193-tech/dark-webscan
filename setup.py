from setuptools import find_packages, setup

setup(
    name="dark-webscan",
    version="3.5.0",
    description="DARK-WEBSCAN - Website Vulnerability Scanner by DARK IBRAHIM",
    author="DARK IBRAHIM",
    url="https://github.com/darkibrahim193-tech",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "requests>=2.31.0,<3.0",
        "beautifulsoup4>=4.12.0,<5.0",
        "urllib3>=2.0.0,<3.0",
        "colorama>=0.4.6,<1.0",
        "rich>=13.0.0,<15.0",
    ],
    entry_points={
        "console_scripts": [
            "dark-webscan=dark_webscan.cli:main",
        ],
    },
)
