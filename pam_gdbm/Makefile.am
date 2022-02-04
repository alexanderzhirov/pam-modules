# This file is part of pam-modules.
# Copyright (C) 2022 Sergey Poznyakoff
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 3 of the License, or (at your
# option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along
# with this program.  If not, see <http://www.gnu.org/licenses/>. */

include $(top_srcdir)/Make.rules

pamdir=@PAMDIR@
pam_LTLIBRARIES = pam_gdbm.la
AM_CPPFLAGS += -DMODULE_NAME=\"pam_gdbm\"
pam_gdbm_la_SOURCES = pam_gdbm.c
pam_gdbm_la_LIBADD = @PAM_MISC@ -lgdbm
