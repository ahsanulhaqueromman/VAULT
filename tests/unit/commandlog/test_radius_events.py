"""Session Log: RADIUS logins and accounting Stops -> events (the user's address, devices behind NAT)."""
import unittest
from datetime import datetime, timedelta, timezone

from data_access.commandlog.radius_events import login_of, place_stops, user_address

T0 = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
PUBLIC, PRIVATE = "103.88.140.188", "192.168.162.178"


def at(seconds):
    return T0 + timedelta(seconds=seconds)


class UserAddressTests(unittest.TestCase):
    def test_addresses_kept(self):
        self.assertEqual(user_address("10.10.10.7"), "10.10.10.7")
        self.assertEqual(user_address(" 2001:db8::5 "), "2001:db8::5")
        self.assertEqual(user_address("[2001:db8::5]"), "2001:db8::5")

    def test_other_values_dropped(self):
        for value in ("", None, "async", "00-11-22-33-44-55", "aa:bb:cc:dd:ee:ff", "tty2", "10.0.0.5:22"):
            self.assertEqual(user_address(value), "", value)


class PlaceStopsTests(unittest.TestCase):
    logins = [("ahsan", PUBLIC, at(0), "10.10.10.7")]

    def test_stop_on_a_shown_device_stays(self):
        stops = [("ahsan", PUBLIC, at(1), at(600), "10.10.10.7")]
        self.assertEqual(place_stops(stops, [], {PUBLIC}), [("ahsan", PUBLIC, at(600), at(1))])

    def test_stop_behind_nat_moves_to_the_login(self):
        stops = [("ahsan", PRIVATE, at(1), at(600), "10.10.10.7")]
        self.assertEqual(place_stops(stops, self.logins, {PUBLIC}), [("ahsan", PUBLIC, at(600), at(1))])

    def test_stop_without_address_matches_on_time(self):
        stops = [("ahsan", PRIVATE, at(-30), at(600), "")]
        self.assertEqual(place_stops(stops, [("ahsan", PUBLIC, at(0), "")], {PUBLIC}), [("ahsan", PUBLIC, at(600), at(-30))])

    def test_other_address_user_or_time_is_not_matched(self):
        for stop in (("ahsan", PRIVATE, at(1), at(600), "10.10.10.99"),     # another person's session
                     ("rahim", PRIVATE, at(1), at(600), "10.10.10.7"),      # another user
                     ("ahsan", PRIVATE, at(900), at(1200), "10.10.10.7"),   # began long after the login
                     ("ahsan", PRIVATE, None, at(600), "10.10.10.7")):      # start unknown
            self.assertEqual(place_stops([stop], self.logins, {PUBLIC}), [], stop)

    def test_closest_login_wins(self):
        logins = [("ahsan", PUBLIC, at(0), ""), ("ahsan", "10.252.0.149", at(90), "")]
        stops = [("ahsan", PRIVATE, at(80), at(600), "")]
        self.assertEqual(place_stops(stops, logins, {PUBLIC, "10.252.0.149"}), [("ahsan", "10.252.0.149", at(600), at(80))])



class LoginOfTests(unittest.TestCase):
    def test_closest_login_in_the_window(self):
        logins = [at(0), at(20)]                    # a WebFig refresh: logged in again 20 s later
        self.assertEqual(login_of(at(1), logins), 0)      # the Stop of the first login, not the current one
        self.assertEqual(login_of(at(21), logins), 1)
        self.assertIsNone(login_of(at(500), logins))
        self.assertIsNone(login_of(None, logins))
        self.assertIsNone(login_of(at(0), []))


if __name__ == "__main__":
    unittest.main()
