"""No-op replacement for upstream's create-ranger-services.py.

The apache/ranger image's start script runs this once after first setup to create
demo services (dev_hdfs, dev_hive, ...). warpy registers its own service
definitions and services with `warpy apply` (warpy.ranger.admin.RangerAdmin), so
the demo services are skipped to keep Ranger clean.
"""

print("warpy: skipping upstream demo service creation")
