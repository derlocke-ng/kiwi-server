"""Keep the original import and the starter target's module as one object."""
import importlib
import sys

from . import targets

sys.modules[__name__] = importlib.import_module(".starter", targets.for_add("starter").__name__)
