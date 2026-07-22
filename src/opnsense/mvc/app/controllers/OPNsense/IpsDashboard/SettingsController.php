<?php

namespace OPNsense\IpsDashboard;

class SettingsController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/IpsDashboard/settings');
    }
}
