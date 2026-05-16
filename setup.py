from setuptools import setup, find_packages

setup(
    name="binscope",
    version="0.1.0",
    description="Binary Scope Analyzer for LLM outputs — verify compiled binaries",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Aman Sachan",
    author_email="amansachan92905@gmail.com",
    url="https://github.com/AmSach/BinScope",
    packages=find_packages(),
    package_dir={"": "src"},
    entry_points={
        "console_scripts": [
            "binscope=binscope.cli:main",
        ],
    },
    python_requires=">=3.10",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Build Tools",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)