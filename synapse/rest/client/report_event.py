# Copyright 2016 OpenMarket Ltd
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import hashlib
import logging
from base64 import b64encode
from http import HTTPStatus
from typing import TYPE_CHECKING, Optional, Tuple

from synapse.api.errors import AuthError, Codes, NotFoundError, SynapseError
from synapse.http.server import HttpServer
from synapse.http.servlet import RestServlet, parse_json_object_from_request
from synapse.http.site import SynapseRequest
from synapse.types import JsonDict
from synapse.util import json_encoder

from ._base import client_patterns

if TYPE_CHECKING:
    from synapse.server import HomeServer

logger = logging.getLogger(__name__)


def verify_peppered_hash(
    plaintext_event: JsonDict,
    ciphertext: str,
    verification_hash: str,
) -> bool:
    """
    Verify MSC4382 peppered hash for E2EE content reports.

    Args:
        plaintext_event: The claimed plaintext event structure
        ciphertext: The ciphertext from the encrypted event
        verification_hash: The stored verification hash

    Returns:
        True if verification succeeds, False otherwise
    """
    try:
        # Encode plaintext as canonical JSON
        plaintext_json = json_encoder.encode_canonical_json(plaintext_event)

        # Compute hash: SHA-256(plaintext || ciphertext)
        hash_input = plaintext_json + ciphertext.encode('utf-8')
        computed_hash = hashlib.sha256(hash_input).digest()
        computed_hash_b64 = b64encode(computed_hash).decode('ascii')

        return computed_hash_b64 == verification_hash
    except Exception as e:
        logger.warning("Failed to verify peppered hash: %s", e)
        return False


class ReportEventRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/report/(?P<event_id>[^/]*)$")

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs
        self.auth = hs.get_auth()
        self.clock = hs.get_clock()
        self.store = hs.get_datastores().main
        self._event_handler = self.hs.get_event_handler()

    async def on_POST(
        self, request: SynapseRequest, room_id: str, event_id: str
    ) -> Tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)
        user_id = requester.user.to_string()

        body = parse_json_object_from_request(request)

        if not isinstance(body.get("reason", ""), str):
            raise SynapseError(
                HTTPStatus.BAD_REQUEST,
                "Param 'reason' must be a string",
                Codes.BAD_JSON,
            )
        if type(body.get("score", 0)) is not int:  # noqa: E721
            raise SynapseError(
                HTTPStatus.BAD_REQUEST,
                "Param 'score' must be an integer",
                Codes.BAD_JSON,
            )

        try:
            event = await self._event_handler.get_event(
                requester.user, room_id, event_id, show_redacted=False
            )
        except AuthError:
            # The event exists, but this user is not allowed to access this event.
            event = None

        if event is None:
            raise NotFoundError(
                "Unable to report event: "
                "it does not exist or you aren't able to see it."
            )

        # MSC4382: Verify peppered hash if plaintext provided
        verified: Optional[bool] = None
        plaintext_event = body.get("org.matrix.msc4382.plaintext")

        if plaintext_event is not None:
            # Check if this is an encrypted event with verification_hash
            event_content = event.content
            if event.type == "m.room.encrypted":
                verification_hash = event_content.get("org.matrix.msc4382.verification_hash")
                ciphertext = event_content.get("ciphertext")

                if verification_hash and ciphertext:
                    verified = verify_peppered_hash(
                        plaintext_event,
                        ciphertext,
                        verification_hash,
                    )

                    if not verified:
                        logger.warning(
                            "Report verification FAILED for event %s by user %s",
                            event_id,
                            user_id,
                        )
                    else:
                        logger.info(
                            "Report verification SUCCEEDED for event %s by user %s",
                            event_id,
                            user_id,
                        )

        # Store report with verification result
        report_content = dict(body)
        if verified is not None:
            report_content["org.matrix.msc4382.verified"] = verified

        await self.store.add_event_report(
            room_id=room_id,
            event_id=event_id,
            user_id=user_id,
            reason=body.get("reason"),
            content=report_content,
            received_ts=self.clock.time_msec(),
        )

        return 200, {}


def register_servlets(hs: "HomeServer", http_server: HttpServer) -> None:
    ReportEventRestServlet(hs).register(http_server)
