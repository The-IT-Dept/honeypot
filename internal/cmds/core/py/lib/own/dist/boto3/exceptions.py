class Boto3Error(Exception):
    pass


class S3UploadFailedError(Boto3Error):
    pass


class ResourceNotExistsError(Boto3Error):
    def __init__(self, service_name, available_services, has_low_level_client):
        super().__init__(f"The '{service_name}' resource does not exist.\nThe available resources are:\n   - " + "\n   - ".join(available_services) + "\n" + (f"\nConsider using a boto3.client('{service_name}') instead of a resource for '{service_name}'" if has_low_level_client else ""))
