"""Tests simulés du collecteur AWS, sans accès réseau."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    OperationNotPageableError,
)

from data.local import boto3_collector as collector


def _client_with_pages(*pages: dict) -> tuple[Mock, Mock]:
    client = Mock()
    paginator = Mock()
    paginator.paginate.return_value = list(pages)
    client.get_paginator.return_value = paginator
    return client, paginator


class Boto3CollectorTests(unittest.TestCase):
    def test_safe_call_records_client_and_botocore_errors_with_context(self) -> None:
        failures = (
            (
                ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "fixture denied"}},
                    "GetDetector",
                ),
                "AccessDenied",
            ),
            (
                EndpointConnectionError(endpoint_url="https://fixture.invalid"),
                "EndpointConnectionError",
            ),
            (NoCredentialsError(), "NoCredentialsError"),
        )

        for error, expected_code in failures:
            with self.subTest(error=type(error).__name__):
                errors: list[dict] = []

                def fail(**_kwargs: object) -> None:
                    raise error

                result, code = collector.safe_call(
                    fail,
                    "guardduty",
                    "get_detector",
                    errors,
                    resource="fixture-detector",
                    DetectorId="fixture-detector",
                )

                self.assertIsNone(result)
                self.assertEqual(code, expected_code)
                self.assertEqual(
                    errors[0]["service"],
                    "guardduty",
                )
                self.assertEqual(errors[0]["operation"], "get_detector")
                self.assertEqual(errors[0]["resource"], "fixture-detector")
                self.assertEqual(errors[0]["error_code"], expected_code)
                self.assertEqual(
                    errors[0]["error_type"],
                    type(error).__name__,
                )
                self.assertTrue(errors[0]["message"])

    def test_paginator_aggregates_pages_and_records_endpoint_errors(self) -> None:
        client, paginator = _client_with_pages(
            {"DetectorIds": ["detector-a"]},
            {"DetectorIds": ["detector-b"]},
        )
        errors: list[dict] = []
        result = collector.paginate(
            client,
            "list_detectors",
            "DetectorIds",
            "guardduty",
            errors,
        )
        self.assertEqual(result, ["detector-a", "detector-b"])
        paginator.paginate.assert_called_once_with()

        failing_client = Mock()
        failing_paginator = Mock()
        endpoint_error = EndpointConnectionError(
            endpoint_url="https://fixture.invalid"
        )

        def fail_while_iterating(**_kwargs: object):
            raise endpoint_error
            yield {}

        failing_paginator.paginate.side_effect = fail_while_iterating
        failing_client.get_paginator.return_value = failing_paginator
        failed = collector.paginate(
            failing_client,
            "list_detectors",
            "DetectorIds",
            "guardduty",
            errors,
            DetectorId="fixture-detector",
        )
        self.assertIsNone(failed)
        self.assertEqual(errors[-1]["error_type"], "EndpointConnectionError")
        self.assertEqual(errors[-1]["resource"], "fixture-detector")

    def test_paginator_rejects_malformed_pages_with_context(self) -> None:
        client = Mock()
        paginator = Mock()
        paginator.paginate.return_value = [["not", "an", "object"]]
        client.get_paginator.return_value = paginator
        errors: list[dict] = []

        result = collector.paginate(
            client,
            "list_detectors",
            "DetectorIds",
            "guardduty",
            errors,
            DetectorId="fixture-detector",
        )

        self.assertIsNone(result)
        self.assertEqual(errors[0]["service"], "guardduty")
        self.assertEqual(errors[0]["operation"], "list_detectors")
        self.assertEqual(errors[0]["resource"], "fixture-detector")
        self.assertEqual(errors[0]["error_type"], "TypeError")

    def test_manual_pagination_follows_sdk_tokens_when_paginator_is_unavailable(self) -> None:
        operation_model = SimpleNamespace(
            input_shape=SimpleNamespace(
                members={"NextToken": object(), "MaxResults": object()}
            ),
            output_shape=SimpleNamespace(members={"Items": object(), "NextToken": object()}),
        )
        service_model = SimpleNamespace(
            operation_names=["GetApis"],
            operation_model=lambda _name: operation_model,
        )
        client = Mock()
        client.meta = SimpleNamespace(service_model=service_model)
        client.get_paginator.side_effect = OperationNotPageableError(
            operation_name="GetApis"
        )
        client.get_apis.side_effect = [
            {"Items": [{"ApiId": "api-a"}], "NextToken": "token-a"},
            {"Items": [{"ApiId": "api-b"}]},
        ]
        errors: list[dict] = []

        result = collector.paginate(
            client,
            "get_apis",
            "Items",
            "apigatewayv2",
            errors,
        )

        self.assertEqual(result, [{"ApiId": "api-a"}, {"ApiId": "api-b"}])
        self.assertEqual(
            client.get_apis.call_args_list,
            [
                call(MaxResults="100"),
                call(MaxResults="100", NextToken="token-a"),
            ],
        )
        self.assertEqual(errors, [])

    def test_collect_guardduty_uses_regional_detector_ids_and_configs(self) -> None:
        client, paginator = _client_with_pages(
            {"DetectorIds": ["detector-a"]},
            {"DetectorIds": ["detector-b"]},
        )
        client.get_detector.side_effect = lambda DetectorId: {
            "Status": "ENABLED",
            "FindingPublishingFrequency": "FIFTEEN_MINUTES",
            "DataSources": {"S3Logs": {"Status": "ENABLED"}},
            "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
        }
        errors: list[dict] = []

        with patch.object(collector.boto3, "client", return_value=client) as factory:
            result = collector.collect_guardduty(errors)

        factory.assert_called_once_with("guardduty", region_name="eu-west-3")
        self.assertEqual(result["region"], "eu-west-3")
        self.assertEqual(
            [item["id"] for item in result["detectors"]],
            ["detector-a", "detector-b"],
        )
        self.assertEqual(
            result["detectors"][0]["configuration"]["status"],
            "ENABLED",
        )
        self.assertEqual(len(paginator.paginate.call_args_list), 1)
        self.assertEqual(errors, [])

    def test_collect_lambda_paginates_and_omits_environment_values(self) -> None:
        client, _paginator = _client_with_pages(
            {
                "Functions": [
                    {"FunctionName": "fixture-function", "FunctionArn": "arn:fixture:lambda"}
                ]
            }
        )
        client.get_function_configuration.return_value = {
            "FunctionArn": "arn:fixture:lambda",
            "Runtime": "python3.12",
            "Role": "arn:fixture:iam-role",
            "Environment": {"Variables": {"TOKEN": "fixture-secret-value"}},
            "VpcConfig": {
                "VpcId": "vpc-fixture",
                "SubnetIds": ["subnet-fixture"],
                "SecurityGroupIds": ["sg-fixture"],
            },
            "TracingConfig": {"Mode": "Active"},
        }
        errors: list[dict] = []

        with patch.object(collector.boto3, "client", return_value=client) as factory:
            result = collector.collect_lambda(errors)

        factory.assert_called_once_with("lambda", region_name="eu-west-3")
        configuration = result["functions"][0]["configuration"]
        self.assertEqual(configuration["environment_variable_names"], ["TOKEN"])
        self.assertNotIn("fixture-secret-value", repr(result))
        self.assertEqual(configuration["vpc"]["vpc_id"], "vpc-fixture")
        self.assertEqual(configuration["tracing_mode"], "Active")
        client.get_function_configuration.assert_called_once_with(
            FunctionName="fixture-function"
        )
        self.assertEqual(errors, [])

    def test_collect_sns_and_sqs_reads_security_attributes(self) -> None:
        sns_client, _ = _client_with_pages(
            {"Topics": [{"TopicArn": "arn:aws:sns:eu-west-3:111111111111:fixture"}]}
        )
        sns_client.get_topic_attributes.return_value = {
            "Attributes": {
                "Owner": "111111111111",
                "Policy": "{\"Version\":\"2012-10-17\"}",
                "KmsMasterKeyId": "alias/fixture",
            }
        }
        sqs_client, _ = _client_with_pages(
            {"QueueUrls": ["https://sqs.eu-west-3.amazonaws.com/111111111111/fixture"]}
        )
        sqs_client.get_queue_attributes.return_value = {
            "Attributes": {
                "QueueArn": "arn:aws:sqs:eu-west-3:111111111111:fixture",
                "SqsManagedSseEnabled": "true",
                "RedrivePolicy": "{\"maxReceiveCount\":\"3\"}",
            }
        }
        clients = {"sns": sns_client, "sqs": sqs_client}
        errors: list[dict] = []

        with patch.object(
            collector.boto3,
            "client",
            side_effect=lambda service, **_kwargs: clients[service],
        ) as factory:
            sns_result = collector.collect_sns(errors)
            sqs_result = collector.collect_sqs(errors)

        self.assertEqual(
            factory.call_args_list,
            [
                call("sns", region_name="eu-west-3"),
                call("sqs", region_name="eu-west-3"),
            ],
        )
        self.assertEqual(sns_result["topics"][0]["name"], "fixture")
        self.assertEqual(
            sns_result["topics"][0]["attributes"]["KmsMasterKeyId"],
            "alias/fixture",
        )
        self.assertEqual(
            sqs_result["queues"][0]["arn"],
            "arn:aws:sqs:eu-west-3:111111111111:fixture",
        )
        requested = sqs_client.get_queue_attributes.call_args.kwargs["AttributeNames"]
        self.assertIn("RedrivePolicy", requested)
        self.assertIn("SqsManagedSseEnabled", requested)
        self.assertEqual(errors, [])

    def test_collect_apigateway_reads_rest_and_http_apis_in_target_region(self) -> None:
        rest_client, _ = _client_with_pages(
            {
                "items": [
                    {
                        "id": "rest-api-id",
                        "name": "fixture-rest",
                        "disableExecuteApiEndpoint": True,
                    }
                ]
            }
        )
        http_client, _ = _client_with_pages(
            {
                "Items": [
                    {
                        "ApiId": "http-api-id",
                        "Name": "fixture-http",
                        "ProtocolType": "HTTP",
                        "DisableExecuteApiEndpoint": True,
                    },
                    {
                        "ApiId": "websocket-api-id",
                        "Name": "fixture-websocket",
                        "ProtocolType": "WEBSOCKET",
                    },
                ]
            }
        )
        clients = {"apigateway": rest_client, "apigatewayv2": http_client}
        errors: list[dict] = []

        with patch.object(
            collector.boto3,
            "client",
            side_effect=lambda service, **_kwargs: clients[service],
        ) as factory:
            result = collector.collect_apigateway(errors)

        self.assertEqual(
            factory.call_args_list,
            [
                call("apigateway", region_name="eu-west-3"),
                call("apigatewayv2", region_name="eu-west-3"),
            ],
        )
        self.assertEqual(result["rest_apis"][0]["id"], "rest-api-id")
        self.assertTrue(
            result["rest_apis"][0]["disable_execute_api_endpoint"]
        )
        self.assertEqual(result["http_apis"][0]["protocol_type"], "HTTP")
        self.assertEqual(len(result["http_apis"]), 1)
        self.assertEqual(errors, [])

    def test_cloudwatch_includes_composite_alarm_expression(self) -> None:
        cloudwatch = Mock()
        alarm_paginator = Mock()

        def alarm_pages(**kwargs: object) -> list[dict]:
            if kwargs.get("AlarmTypes") == ["CompositeAlarm"]:
                return [
                    {
                        "CompositeAlarms": [
                            {
                                "AlarmName": "composite-fixture",
                                "AlarmArn": "arn:fixture:composite",
                                "StateValue": "ALARM",
                                "ActionsEnabled": True,
                                "AlarmRule": "ALARM(\"metric-fixture\")",
                            }
                        ]
                    }
                ]
            return [{"MetricAlarms": []}]

        alarm_paginator.paginate.side_effect = alarm_pages
        cloudwatch.get_paginator.return_value = alarm_paginator
        logs, _ = _client_with_pages({"logGroups": []})
        errors: list[dict] = []

        with patch.object(
            collector.boto3,
            "client",
            side_effect=lambda service, **_kwargs: {
                "cloudwatch": cloudwatch,
                "logs": logs,
            }[service],
        ):
            result = collector.collect_cloudwatch(errors)

        self.assertEqual(
            result["composite_alarms"][0]["expression"],
            'ALARM("metric-fixture")',
        )
        self.assertTrue(result["composite_alarms"][0]["actions_enabled"])
        self.assertEqual(
            [
                call.kwargs["AlarmTypes"]
                for call in alarm_paginator.paginate.call_args_list
            ],
            [["MetricAlarm"], ["CompositeAlarm"]],
        )
        self.assertEqual(errors, [])

    def test_identity_and_inventory_schema_capture_failure_without_stopping_services(self) -> None:
        sts = Mock()
        sts.get_caller_identity.return_value = {
            "Account": "111111111111",
            "Arn": "arn:aws:iam::111111111111:user/fixture",
            "UserId": "fixture-user",
        }
        errors: list[dict] = []
        with patch.object(collector.boto3, "client", return_value=sts):
            identity = collector.collect_account_identity(errors)
        self.assertEqual(identity["Account"], "111111111111")

        patches = {
            "collect_account_identity": Mock(return_value=identity),
            "collect_iam": Mock(return_value={"users": []}),
            "collect_cloudtrail": Mock(return_value=[]),
            "collect_cloudwatch": Mock(return_value={"alarms": [], "composite_alarms": []}),
            "collect_kms": Mock(return_value=[]),
            "collect_s3": Mock(return_value={"buckets": []}),
            "collect_ec2_network": Mock(return_value={"vpcs": [], "security_groups": []}),
            "collect_guardduty": Mock(side_effect=NoCredentialsError()),
            "collect_lambda": Mock(return_value={"functions": []}),
            "collect_sns": Mock(return_value={"topics": []}),
            "collect_sqs": Mock(return_value={"queues": []}),
            "collect_apigateway": Mock(return_value={"rest_apis": [], "http_apis": []}),
        }
        with patch.multiple(collector, **patches):
            inventory = collector.collect_inventory()

        for section in (
            "account",
            "iam",
            "cloudtrail",
            "cloudwatch",
            "kms",
            "s3",
            "network",
            "guardduty",
            "lambda",
            "sns",
            "sqs",
            "apigateway",
        ):
            self.assertIn(section, inventory)
        self.assertEqual(inventory["target_region"], "eu-west-3")
        self.assertIsNone(inventory["guardduty"]["detectors"])
        self.assertEqual(inventory["lambda"]["functions"], [])
        self.assertEqual(inventory["errors"][0]["service"], "guardduty")
        self.assertEqual(inventory["errors"][0]["error_type"], "NoCredentialsError")
        self.assertTrue(inventory["collected_at"])

    def test_main_writes_json_and_prints_counts_for_all_services(self) -> None:
        inventory = {
            "collected_at": "2026-01-01T00:00:00+00:00",
            "target_region": "eu-west-3",
            "account": {"Account": "fixture-account", "Arn": "fixture-arn", "UserId": "fixture-user"},
            "iam": {"users": [{}], "roles": [], "attached_policies": []},
            "cloudtrail": [],
            "cloudwatch": {
                "alarms": [],
                "composite_alarms": [{}],
                "log_groups": [],
            },
            "kms": [],
            "s3": {"buckets": []},
            "network": {"vpcs": [], "security_groups": []},
            "guardduty": {"detectors": [{}, {}]},
            "lambda": {"functions": [{}]},
            "sns": {"topics": []},
            "sqs": {"queues": []},
            "apigateway": {"rest_apis": [{}], "http_apis": []},
            "errors": [{}, {}],
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "inventory.json"
            with (
                patch.object(collector, "collect_inventory", return_value=inventory),
                patch.object(collector, "OUTPUT_FILE", output_path),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                collector.main()

            self.assertEqual(
                json.loads(output_path.read_text(encoding="utf-8")),
                inventory,
            )
        self.assertIn("GuardDuty      : 2", stdout.getvalue())
        self.assertIn("CompositeAlarms=1", stdout.getvalue())
        self.assertIn("Erreurs API    : 2", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
