#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# This file is part of DrayTek-Tools <https://github.com/Matthew1471/DrayTek-Tools>
# Copyright (C) 2024 Matthew1471!
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3 as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
DrayTek® Vigor™ DSL Status Message Module.
This module provides methods for representing DSL Status broadcasts.
"""

# Import the Enum class for creating enumerations.
from enum import Enum

# We use the struct library to interpret bytes as packed binary data.
import struct


# pylint: disable=too-many-instance-attributes
# This is a data class so is expected to have many instance attributes.
class Message:
    """
    A class to represent a single DrayTek® Vigor™ DSL Status broadcast message.
    """

    # The format string for the struct pack and unpack methods.
    FORMAT_STRING = '!iiiiiiiiiiii19sx17sx15sx9sx'

    # An alternative format string for the struct pack and unpack methods.
    # This version allows the null bytes in strings to be manipulated.
    # This is useful when trying to create a buffer overflow.
    FORMAT_STRING_UNSAFE = '!iiiiiiiiiiii20s18s16s10s'

    class WanType(Enum):
        """
        Enumeration for different types of Wide Area Network (WAN) connections.

        Attributes:
            ETHERNET (int): Ethernet wired network link.
            ADSL (int): Asymmetric Digital Subscriber Line.
            FIBER (int): Fiber optic line.
            VIRTUAL_ETHERNET (int): Virtual Ethernet WAN link.
            VIRTUAL_ADSL (int): Virtual Asymmetric Digital Subscriber Line.
            VDSL (int): Very-high-bit-rate Digital Subscriber Line.
            WIRELESS (int): Wireless network link.
            WIRELESS_5G (int): 5G wireless network link.
            GFAST (int): G.fast (ITU-T G.9700/G.9701) copper line.
        """
        ETHERNET = 0
        ADSL = 1
        FIBER = 2
        USB = 3
        VIRTUAL_ETHERNET = 4
        VIRTUAL_ADSL = 5
        VDSL = 6
        WIRELESS = 7
        WIRELESS_5G = 8
        GFAST = 9

    @staticmethod
    def _truncate_string(string_bytes):
        """
        Truncate the string bytes at the first null terminator.

        C typically uses a null byte to indicate the end of a string in a fixed length structure.
        This internal method truncates any byte array after the first null byte.

        Args:
            string_bytes (bytes): A string encoded as bytes.

        Returns:
            str: The bytes truncated up to the first null byte.
        """

        # Unlike Python, C uses null-terminated strings, truncate them.
        return string_bytes.split(sep=b'\0', maxsplit=1)[0]

    @staticmethod
    def convert_bytes_to_tuple(payload, unsafe=False):
        """
        Convert DSL Status bytes to a tuple.

        This static method takes DSL Status bytes, converts the data types and
        separates the attributes into a tuple.

        Args:
            payload (bytes): A DSL Status message in bytes.

            unsafe (bool, optional):
                Whether to allow the null byte to be replaced in strings to allow a buffer
                overflow. Defaults to False.

        Returns:
            tuple: A tuple of each of the attributes.
        """

        # We use struct to unpack the payload data.
        return struct.unpack(
            Message.FORMAT_STRING_UNSAFE if unsafe else Message.FORMAT_STRING,
            payload
        )

    def __init__(self, payload=None, truncate_strings=True, unsafe=False):
        """
        Initialize a DrayTek® Vigor DSL Status message instance, optionally with existing data.

        Args:
            payload (bytes, optional):
                The bytes of a DSL Status message to optionally initalise this instance with.
                Defaults to None.
            truncate_strings (bool, optional):
                Whether to truncate any excess data in the null-terminated strings.
                Defaults to True.
            unsafe (bool, optional):
                Whether to allow the null byte to be replaced in strings to allow a buffer
                overflow. Defaults to False.

        Raises:
            ValueError: If the payload type is not a supported type.
        """

        # Is an empty DSL Status Message instance being requested?
        if payload is None:
            # Set blank initial values.
            self.dsl_upload_speed = 0
            self.dsl_download_speed = 0
            self.adsl_tx_cells = 0
            self.adsl_rx_cells = 0
            self.adsl_tx_crc_errors = 0
            self.adsl_rx_crc_errors = 0
            self.wan_type = 0
            self.timestamp = 0
            self.vdsl_snr_upload = 0
            self.vdsl_snr_download = 0
            self.adsl_loop_att = 0
            self.adsl_snr_margin = 0
            self.modem_running_firmware_version = bytearray(19)
            self.modem_running_mode = bytearray(17)
            self.modem_running_state = bytearray(15)
            self.padding = bytearray(9)
        # Has the user asked to initialise this object from a byte array?
        elif isinstance(payload, bytes):
            # We use struct to unpack the payload data bytes.
            converted_tuple = self.convert_bytes_to_tuple(payload, unsafe)

            # Set the attributes from the unpacked tuple.
            self.set_from_tuple(converted_tuple, truncate_strings)
        # Unsupported type supplied.
        else:
            raise ValueError(f'Initialising from a {type(payload)} is not supported.')

    def convert_to_bytes(self, unsafe=False):
        """
        Converts this instance to a packed series of bytes.

        Args:
            unsafe (bool, optional):
                Whether to allow the null byte to be replaced in strings to allow a buffer
                overflow. Defaults to False.

        Returns:
            bytes: The packed bytes representing this DSL Status Message instance.
        """
        return struct.pack(
            Message.FORMAT_STRING_UNSAFE if unsafe else Message.FORMAT_STRING,
            self.dsl_upload_speed,
            self.dsl_download_speed,
            self.adsl_tx_cells,
            self.adsl_rx_cells,
            self.adsl_tx_crc_errors,
            self.adsl_rx_crc_errors,
            self.wan_type,
            self.timestamp,
            self.vdsl_snr_upload,
            self.vdsl_snr_download,
            self.adsl_loop_att,
            self.adsl_snr_margin,
            self.modem_running_firmware_version,
            self.modem_running_mode,
            self.modem_running_state,
            self.padding
        )

    def set_from_tuple(self, tuple_data, truncate_arrays = True):
        """
        Sets the attributes in this Message instance to the supplied tuple data.

        Args:
            tuple_data (tuple): The data to set this Message instance's attributes to.

            truncate_strings (bool, optional):
                Whether to truncate any excess data in the null-terminated strings.
                Defaults to True.

        Returns:
            None
        """

        # Define the attributes in the order they appear in the tuple.
        attributes = [
            'dsl_upload_speed',
            'dsl_download_speed',
            'adsl_tx_cells',
            'adsl_rx_cells',
            'adsl_tx_crc_errors',
            'adsl_rx_crc_errors',
            'wan_type',
            'timestamp',
            'vdsl_snr_upload',
            'vdsl_snr_download',
            'adsl_loop_att',
            'adsl_snr_margin',
            'modem_running_firmware_version',
            'modem_running_mode',
            'modem_running_state',
            'padding'
        ]

        # Some tuple fields are null-terminated strings and may need to be handled separately.
        string_fields = {'modem_running_firmware_version', 'modem_running_mode', 'modem_running_state', 'padding'}

        # Set the Message attributes from the tuple fields.
        for index, attribute in enumerate(attributes):
            # Some attributes need to be handled differently if string truncation is requested.
            if truncate_arrays and attribute in string_fields:
                value = self._truncate_string(tuple_data[index])
            else:
                value = tuple_data[index]

            # Set the attribute.
            setattr(self, attribute, value)

    def __str__(self):
        """
        Converts this Message instance to a string representation of its contents.

        Returns:
            string: A string representing this DSL Status Message instance.
        """
        return (
            f' DSL Upload Speed: {self.dsl_upload_speed} bps'
            f' ({self.dsl_upload_speed // 1000000} Mbps)\n'
            f' DSL Download Speed: {self.dsl_download_speed} bps'
            f' ({self.dsl_download_speed // 1000000} Mbps)\n'
            f' ADSL TX Cells: {self.adsl_tx_cells}\n'
            f' ADSL RX Cells: {self.adsl_rx_cells}\n'
            f' ADSL TX CRC Errors: {self.adsl_tx_crc_errors}\n'
            f' ADSL RX CRC Errors: {self.adsl_rx_crc_errors}\n'
            f' WAN Type: {Message.WanType(self.wan_type).name}\n'
            f' Timestamp: {self.timestamp}\n'
            f' VDSL SNR Upload: {self.vdsl_snr_upload}\n'
            f' VDSL SNR Download: {self.vdsl_snr_download}\n'
            f' ADSL Loop Attenuation: {self.adsl_loop_att}\n'
            f' ADSL SNR Margin: {self.adsl_snr_margin}\n'
            f' Modem Running Firmware Version: {bytes(self.modem_running_firmware_version)}\n'
            f' Modem Running Mode: {bytes(self.modem_running_mode)}\n'
            f' Modem Running State: {bytes(self.modem_running_state)}\n'
            f' Padding: {bytes(self.padding)}\n'
        )
